"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

logins.py: stored results of the per-account stolen-login check

Only masked addresses (j***@vendor.com) and non-identifying infection details
(date, operating system, malware family) are stored. Never full addresses,
passwords, computer names or IP addresses.
"""

import json

SCHEMA = """
CREATE TABLE IF NOT EXISTS login_checks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id   INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    checked_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    checked_by  TEXT,
    results     TEXT NOT NULL
);
"""


def ensure_tables(conn):
    conn.executescript(SCHEMA)


def save(conn, vendor_id, results, checked_by=None):
    conn.execute("INSERT INTO login_checks(vendor_id, checked_at, checked_by, results) "
                 "VALUES (?, datetime('now', 'localtime'), ?, ?)", (vendor_id, checked_by, json.dumps(results)))


def latest(conn, vendor_id):
    row = conn.execute("SELECT * FROM login_checks WHERE vendor_id = ? ORDER BY id DESC LIMIT 1", (vendor_id,)).fetchone()
    if not row:
        return None
    return {"checked_at": row["checked_at"], "checked_by": row["checked_by"], "results": json.loads(row["results"])}
