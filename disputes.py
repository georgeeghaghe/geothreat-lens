"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

disputes.py: when a vendor says "that finding is wrong"

You record the vendor's reply against the exact finding. The app then settles it
from evidence, not opinion:

  open        recorded, waiting for a re-check (Re-verify now or the next scan)
  confirmed   checked again after the dispute and still there
  fixed       checked again after the dispute and gone
  accepted    you decided to accept the risk (your note and name are kept)

A finding that could not be looked at again (for example a host missing from
the subdomain list) stays open: it is never closed as fixed by default.
Every dispute and its outcome appears in the audit record and evidence bundle.
"""

from datetime import datetime, timezone

import changes

STATUSES = ("open", "confirmed", "fixed", "accepted")


def ensure_tables(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS disputes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        vendor_id INTEGER NOT NULL,
        scan_id INTEGER NOT NULL,
        fp TEXT NOT NULL,
        label TEXT NOT NULL,
        reason TEXT NOT NULL,
        raised_by TEXT,
        raised_at TEXT NOT NULL,
        accepted_note TEXT,
        accepted_by TEXT,
        accepted_at TEXT)""")


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def add(conn, vendor_id, scan_id, fp, label, reason, raised_by):
    conn.execute("INSERT INTO disputes(vendor_id, scan_id, fp, label, reason, raised_by, raised_at) "
                 "VALUES(?, ?, ?, ?, ?, ?, ?)",
                 (vendor_id, scan_id, fp, label[:300], reason.strip()[:2000], (raised_by or "").strip()[:120], _now()))


def accept(conn, vendor_id, dispute_id, note, by):
    conn.execute("UPDATE disputes SET accepted_note = ?, accepted_by = ?, accepted_at = ? WHERE id = ? AND vendor_id = ?",
                 (note.strip()[:1000], (by or "").strip()[:120], _now(), dispute_id, vendor_id))


def reopen(conn, vendor_id, dispute_id):
    conn.execute("UPDATE disputes SET accepted_note = NULL, accepted_by = NULL, accepted_at = NULL "
                 "WHERE id = ? AND vendor_id = ?", (dispute_id, vendor_id))


def rows(conn, vendor_id):
    return [dict(r) for r in conn.execute("SELECT * FROM disputes WHERE vendor_id = ? ORDER BY id DESC", (vendor_id,))]


def _stamp(text):
    """'2026-12-20 14:05 UTC' or '2026-12-20 14:05:33' -> comparable '2026-12-20 14:05'"""
    return (text or "")[:16]


def evaluate(d, scans, dims_of, reverify_latest=None):
    """Status of one dispute from the evidence.

    scans: [{"id", "at"}] oldest first. dims_of(scan_id) -> dims.
    reverify_latest: latest Re-verify outcome of the newest scan, or None.
    """
    if d.get("accepted_at"):
        return {"status": "accepted", "why": d.get("accepted_note") or "", "at": d["accepted_at"]}
    rv = reverify_latest or {}
    if rv and _stamp(rv.get("checked_at")) >= _stamp(d["raised_at"]):
        st = (rv.get("results") or {}).get(d["fp"])
        if st == "present":
            return {"status": "confirmed", "why": "still present when re-verified", "at": rv["checked_at"]}
        if st == "fixed":
            return {"status": "fixed", "why": "gone when re-verified", "at": rv["checked_at"]}
    later = [s for s in scans if s["id"] > d["scan_id"]]
    if later:
        newest = later[-1]
        new_dims = dims_of(newest["id"]) or {}
        if d["fp"] in changes.extract(new_dims):
            return {"status": "confirmed", "why": "still observed in a later scan", "at": newest["at"]}
        diff = changes.diff(dims_of(d["scan_id"]) or {}, new_dims)
        if any(f["fp"] == d["fp"] for f in diff["gone"]):
            return {"status": "fixed", "why": "no longer observed in a later scan", "at": newest["at"]}
        return {"status": "open", "why": "not looked at again yet (source or host not checked)", "at": None}
    return {"status": "open", "why": "waiting for Re-verify now or the next scan", "at": None}


def evaluated(conn, vendor_id, scans, dims_of, reverify_latest=None):
    out = []
    for d in rows(conn, vendor_id):
        out.append({**d, **{"result": evaluate(d, scans, dims_of, reverify_latest)}})
    return out


def apply(cards, items):
    """Mark findings that are disputed (latest dispute per finding)."""
    by_fp = {}
    for d in items or []:
        by_fp.setdefault(d["fp"], d)
    for c in cards or []:
        for f in c.get("findings") or []:
            if f["fp"] in by_fp:
                f["dispute"] = by_fp[f["fp"]]
    return cards


def export(items):
    return [{"finding": d["label"], "fingerprint": d["fp"], "vendor_reason": d["reason"], "raised_by": d["raised_by"],
             "raised_at": d["raised_at"], "status": d["result"]["status"], "why": d["result"]["why"],
             "settled_at": d["result"]["at"]} for d in items]
