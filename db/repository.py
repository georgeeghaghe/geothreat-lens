"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

repository.py: read and write vendors, scans and findings in SQLite.
Works with a plain sqlite3 connection so background scan threads can use it.
"""

import json
import sqlite3
from contextlib import contextmanager

import scoring


@contextmanager
def connect(db_path):
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---------------------------------------------------------------- writes

def upsert_vendor(conn, domain, sector, crown_jewels, alert_email):
    conn.execute(
        """INSERT INTO vendors(domain, sector, crown_jewels, alert_email) VALUES (?, ?, ?, ?)
           ON CONFLICT(domain) DO UPDATE SET sector = excluded.sector,
             crown_jewels = excluded.crown_jewels,
             alert_email = COALESCE(excluded.alert_email, vendors.alert_email)""",
        (domain, sector, ",".join(crown_jewels), alert_email or None),
    )
    return conn.execute("SELECT id FROM vendors WHERE domain = ?", (domain,)).fetchone()["id"]


def create_scan(conn, vendor_id, scan_type="manual"):
    cur = conn.execute("INSERT INTO scans(vendor_id, scan_type, status) VALUES (?, ?, 'running')",
                       (vendor_id, scan_type))
    return cur.lastrowid


def save_finding(conn, scan_id, res):
    conn.execute(
        "INSERT INTO findings(scan_id, source, dimension, score, finding, error, raw_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (scan_id, res["source"], res["dimension"], res["score"], res["finding"], res["error"],
         json.dumps(res["raw"])),
    )


def _scan_dimensions(conn, scan_id):
    """{dimension: {"score", "finding", "error", "evidence"}} for one scan."""
    rows = conn.execute("SELECT dimension, score, finding, error, raw_json FROM findings WHERE scan_id = ?",
                        (scan_id,)).fetchall()
    return {r["dimension"]: {"score": r["score"], "finding": r["finding"], "error": r["error"],
                             "evidence": json.loads(r["raw_json"] or "{}")} for r in rows}


def finish_scan(conn, scan_id):
    """Score the scan from its saved findings and mark it complete."""
    row = conn.execute(
        "SELECT v.sector, v.crown_jewels FROM scans s JOIN vendors v ON v.id = s.vendor_id WHERE s.id = ?",
        (scan_id,),
    ).fetchone()
    result = scoring.assess(_scan_dimensions(conn, scan_id), row["sector"], _split(row["crown_jewels"]))
    status = "complete" if result["overall"] is not None else "failed"
    conn.execute("UPDATE scans SET overall_score = ?, status = ? WHERE id = ?",
                 (result["overall"], status, scan_id))
    return result


def rescore_all(conn):
    """Re-score every finished scan with the current method (run once per SCORING_VERSION)."""
    row = conn.execute("SELECT value FROM app_meta WHERE key = 'scoring_version'").fetchone()
    if row and row["value"] == str(scoring.SCORING_VERSION):
        return 0
    scans = conn.execute(
        "SELECT s.id, v.sector, v.crown_jewels FROM scans s JOIN vendors v ON v.id = s.vendor_id "
        "WHERE s.status = 'complete'").fetchall()
    for s in scans:
        result = scoring.assess(_scan_dimensions(conn, s["id"]), s["sector"], _split(s["crown_jewels"]))
        if result["overall"] is not None:
            conn.execute("UPDATE scans SET overall_score = ? WHERE id = ?", (result["overall"], s["id"]))
    conn.execute("INSERT INTO app_meta(key, value) VALUES('scoring_version', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (str(scoring.SCORING_VERSION),))
    return len(scans)


# ---------------------------------------------------------------- reads

def _split(text):
    return [c for c in (text or "").split(",") if c]


def has_vendors(conn):
    return conn.execute("SELECT 1 FROM vendors LIMIT 1").fetchone() is not None


def get_scan(conn, scan_id):
    scan = conn.execute(
        "SELECT s.*, v.domain FROM scans s JOIN vendors v ON v.id = s.vendor_id WHERE s.id = ?", (scan_id,)
    ).fetchone()
    if not scan:
        return None
    findings = conn.execute("SELECT source, score, finding, error FROM findings WHERE scan_id = ?",
                            (scan_id,)).fetchall()
    return {**dict(scan), "findings": {f["source"]: dict(f) for f in findings}}


CERT_PROBLEMS = {"expired": "expired certificate", "name_mismatch": "certificate for the wrong name",
                 "chain_incomplete": "incomplete certificate chain",
                 "untrusted": "untrusted certificate", "expiring": "certificate expiring soon"}


def build_surface(surface_ev, ports_ev, tls_ev, creds_ev=None, certs_ev=None, cves_ev=None):
    """One row per live host: its addresses, open ports, CVEs, certificate, stolen
    logins used on it, and why it is affected.

    The certificate column uses the live HTTPS check when it ran (what the host
    presents today); otherwise the newest certificate seen in the logs."""
    live = {r["host"]: r for r in (certs_ev or {}).get("hosts") or []}
    # CVEs set aside as unlikely matches (cve_match.py) are not counted against a host
    aside = {c["id"] for c in (cves_ev or {}).get("cves") or [] if (c.get("match") or {}).get("status") == "unlikely"}
    by_ip = {h["ip"]: h for h in (ports_ev or {}).get("hosts") or []}
    stolen = {}
    for key in ("employee_login_hosts", "user_login_hosts"):
        for item in (creds_ev or {}).get(key) or []:
            stolen[item["host"]] = stolen.get(item["host"], 0) + item.get("count", 0)
    grade_by_ip = {e.get("ip"): e.get("grade") for e in (tls_ev or {}).get("endpoints") or []}
    rows = []
    for h in (surface_ev or {}).get("hosts") or []:
        ports, risky, cves, grades = set(), [], 0, []
        for ip in h.get("ips") or []:
            rec = by_ip.get(ip) or {}
            ports.update(rec.get("ports") or [])
            if rec.get("shared"):
                continue                      # a shared platform's ports and software are the provider's
            risky += [r for r in rec.get("risky") or [] if r not in risky]
            cves += (len([v for v in rec["vulns"] if v not in aside]) if "vulns" in rec else rec.get("cve_count") or 0)
            if grade_by_ip.get(ip):
                grades.append(grade_by_ip[ip])
        reasons = [f"{r['service']} ({r['port']})" for r in risky if r.get("points", 0) >= 20]
        lc = live.get(h["host"])
        if lc:
            if lc.get("status") in CERT_PROBLEMS:
                reasons.append(CERT_PROBLEMS[lc["status"]])
        elif h.get("cert_expired"):
            reasons.append("expired certificate")
        if cves:
            reasons.append(f"{cves} potential CVEs")
        if any(g in ("T", "M", "F") for g in grades):
            reasons.append("untrusted certificate")
        if stolen.get(h["host"]):
            reasons.append(f"{stolen[h['host']]} stolen logins used here")
        rows.append({**h, "ports": sorted(ports), "risky": risky, "cve_count": cves,
                     "live_cert": {"status": lc["status"], "valid_to": (lc.get("cert") or {}).get("valid_to")}
                     if lc else None,
                     "stolen_logins": stolen.get(h["host"], 0),
                     "grades": grades, "reasons": reasons, "affected": bool(reasons)})
    rows.sort(key=lambda r: (not r["affected"], not r["sensitive"], r["host"].count("."), r["host"]))
    return rows


ALERT_THRESHOLD = 10


def _alerts(history):
    """A score move of more than 10 points between consecutive scans, newest first."""
    out = []
    for prev, cur in zip(history, history[1:]):
        change = cur["score"] - prev["score"]
        if abs(change) > ALERT_THRESHOLD:
            out.append({"date": cur["date"], "change": change,
                        "text": f"Score {'rose' if change > 0 else 'fell'} from {prev['score']} to {cur['score']}"})
    return list(reversed(out))[:10]


def _build_vendor(conn, v):
    scans = conn.execute(
        "SELECT id, overall_score, scanned_at FROM scans WHERE vendor_id = ? AND status = 'complete' "
        "ORDER BY scanned_at, id", (v["id"],)
    ).fetchall()
    if not scans:
        return None
    latest = scans[-1]
    found = _scan_dimensions(conn, latest["id"])
    post = found.get("posture")
    if post and post["score"] is None and not post["error"] and post["evidence"]:
        post["score"] = scoring.posture_score(post["evidence"])    # scans saved before scoring version 4

    dimensions = {}
    for key, _label, _source in scoring.DIMENSIONS:
        r = found.get(key)
        if r is None:
            dimensions[key] = {"score": None, "finding": "Not checked in this scan", "pending": True}
        elif r["score"] is None:
            dimensions[key] = {"score": None, "finding": r["error"] or "No result", "pending": True}
        else:
            dimensions[key] = {"score": r["score"], "finding": r["finding"], "evidence": r["evidence"]}

    surface = found.get("surface") or {}
    crown = _split(v["crown_jewels"])
    certs = found.get("certs") or {}
    calc = scoring.assess({**dimensions, "surface": {"score": None, "evidence": surface.get("evidence") or {}},
                           "certs": {"score": None, "evidence": certs.get("evidence") or {}}},
                          v["sector"], crown)
    history = [{"date": s["scanned_at"][:10], "score": int(round(s["overall_score"]))} for s in scans]
    overall = history[-1]["score"]
    previous = history[-2]["score"] if len(history) > 1 else overall

    return {
        "id": v["id"], "domain": v["domain"], "sector": v["sector"], "crown_jewels": crown,
        "alert_email": v["alert_email"], "dimensions": dimensions, "history": history,
        "surface": {"evidence": surface.get("evidence") or {}, "finding": surface.get("finding"),
                    "error": surface.get("error"),
                    "rows": build_surface(surface.get("evidence"), dimensions["ports"].get("evidence"),
                                          dimensions["tls"].get("evidence"),
                                          dimensions["credentials"].get("evidence"),
                                          certs.get("evidence"), dimensions["cves"].get("evidence"))} if surface else None,
        "alerts": _alerts(history), "reports": None, "prediction": {"enabled": False},
        "base_score": calc["technical"], "weighted_score": calc["weighted"],
        "raised_by_floor": calc["raised_by_floor"], "drivers": calc["drivers"],
        "weights_used": calc["weights_used"], "scored_dimensions": calc["scored"],
        "sector_weight": calc["sector_weight"], "crown_weight": calc["crown_weight"],
        "multiplier": calc["multiplier"], "overall": overall, "previous": previous,
        "delta": overall - previous, "level": scoring.risk_level(overall),
        "last_scan": latest["scanned_at"][:10], "scan_count": len(scans),
    }


def list_scans(conn, vendor_id):
    """Finished scans of one vendor, oldest first: id, date and time, score."""
    rows = conn.execute(
        "SELECT id, overall_score, scanned_at FROM scans WHERE vendor_id = ? AND status = 'complete' "
        "ORDER BY scanned_at, id", (vendor_id,)).fetchall()
    return [{"id": r["id"], "at": r["scanned_at"][:16], "score": int(round(r["overall_score"]))} for r in rows]


def scan_dimensions(conn, scan_id):
    return _scan_dimensions(conn, scan_id)


def list_vendors(conn):
    out = []
    for v in conn.execute("SELECT * FROM vendors ORDER BY domain"):
        built = _build_vendor(conn, v)
        if built:
            out.append(built)
    out.sort(key=lambda x: x["overall"], reverse=True)
    return out


def get_vendor(conn, vendor_id):
    v = conn.execute("SELECT * FROM vendors WHERE id = ?", (vendor_id,)).fetchone()
    return _build_vendor(conn, v) if v else None


def latest_dimensions(conn, vendor_id):
    """Dimensions of the vendor's latest finished scan, or None."""
    row = conn.execute("SELECT id, scanned_at FROM scans WHERE vendor_id = ? AND status = 'complete' "
                       "ORDER BY scanned_at DESC, id DESC LIMIT 1", (vendor_id,)).fetchone()
    if not row:
        return None
    dims = _scan_dimensions(conn, row["id"])
    for d in dims.values():
        d["checked_at"] = (row["scanned_at"] or "")[:16] + " UTC"     # when the scan ran (SQLite stores UTC)
    return dims
