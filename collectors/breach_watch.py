"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

breach_watch.py: "Breach watch" news feed

Downloads the public Have I Been Pwned breach catalogue (no key needed),
caches it in SQLite and serves:
  - the latest breaches added, for the home page
  - breaches that match one of your vendors, for the Vendors page

Local-first: the cache refreshes at most once a day in the background.
With no internet the app keeps showing the last saved copy.

Breach data: Have I Been Pwned, licensed CC BY 4.0.
Run on its own to refresh:  python -m collectors.breach_watch
"""

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import requests

API_URL = "https://haveibeenpwned.com/api/v3/breaches"
TIMEOUT = 30
MAX_AGE = timedelta(hours=24)
_lock = threading.Lock()


# ---------------------------------------------------------------- storage

@contextmanager
def _connect(db_path):
    """Open, commit on success, always close."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def _get_meta(conn, key):
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def _set_meta(conn, key, value):
    conn.execute("INSERT INTO app_meta(key, value) VALUES(?, ?) "
                 "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def last_updated(db_path):
    with _connect(db_path) as conn:
        value = _get_meta(conn, "breach_feed_updated")
    return datetime.fromisoformat(value) if value else None


def is_stale(db_path):
    updated = last_updated(db_path)
    return updated is None or datetime.now(timezone.utc) - updated > MAX_AGE


# ---------------------------------------------------------------- refresh

def refresh(db_path, user_agent="GeoThreatLens-OSINT", session=None):
    """Download the catalogue and replace the local cache.

    Returns the number of breaches saved. Raises requests errors so the
    caller can decide what to do; the old cache is kept on failure.
    """
    http = session or requests
    resp = http.get(API_URL, headers={"User-Agent": user_agent, "Accept": "application/json"},
                    timeout=TIMEOUT)
    resp.raise_for_status()
    breaches = resp.json() or []

    rows = []
    for b in breaches:
        if b.get("IsSpamList") or b.get("IsFabricated") or b.get("IsRetired"):
            continue
        rows.append((
            b.get("Name"), b.get("Title") or b.get("Name"), (b.get("Domain") or "").lower(),
            b.get("BreachDate"), b.get("AddedDate"), int(b.get("PwnCount") or 0),
            json.dumps(b.get("DataClasses") or []), 1 if b.get("IsVerified", True) else 0,
        ))

    with _connect(db_path) as conn:
        conn.execute("DELETE FROM breach_feed")
        conn.executemany("INSERT OR REPLACE INTO breach_feed VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
        _set_meta(conn, "breach_feed_updated", datetime.now(timezone.utc).isoformat())
    return len(rows)


def refresh_in_background(db_path, user_agent="GeoThreatLens-OSINT"):
    """Refresh once if the cache is older than a day, without blocking the page.

    Set GEOTHREAT_OFFLINE=1 to never download the feed (tests, air-gapped machines).
    """
    if os.environ.get("GEOTHREAT_OFFLINE") == "1":
        return
    if not is_stale(db_path) or not _lock.acquire(blocking=False):
        return

    def run():
        try:
            refresh(db_path, user_agent)
        except (requests.RequestException, ValueError):
            pass  # offline or HIBP unavailable: keep the cached copy
        finally:
            _lock.release()

    threading.Thread(target=run, daemon=True, name="breach-watch").start()


# ---------------------------------------------------------------- queries

def _row_to_dict(r):
    d = dict(r)
    d["data_classes"] = json.loads(d["data_classes"] or "[]")
    d["url"] = f"https://haveibeenpwned.com/Breach/{d['name']}"
    return d


def latest(db_path, limit=5):
    """Most recently added breaches, newest first."""
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM breach_feed ORDER BY added_date DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def _same_org(vendor_domain, breach_domain):
    v, b = vendor_domain.lower(), breach_domain.lower()
    return bool(b) and (v == b or v.endswith("." + b) or b.endswith("." + v))


def vendor_matches(db_path, vendor_domains, since_days=365):
    """Breaches added in the last year whose domain matches one of your vendors."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=since_days)).isoformat()
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM breach_feed WHERE domain != '' AND added_date >= ? ORDER BY added_date DESC",
            (cutoff,),
        ).fetchall()
    matches = []
    for r in rows:
        for vd in vendor_domains:
            if _same_org(vd, r["domain"]):
                matches.append({"vendor": vd, **_row_to_dict(r)})
    return matches


if __name__ == "__main__":
    import os
    import sys

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from config import Config

    schema = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db", "schema.sql")
    conn = sqlite3.connect(Config.DATABASE_PATH)
    with open(schema, encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.close()

    count = refresh(Config.DATABASE_PATH, Config.HIBP_USER_AGENT)
    print(f"Saved {count} breaches. Latest five:")
    for b in latest(Config.DATABASE_PATH):
        print(f"  {b['added_date'][:10]}  {b['title']}  ({b['pwn_count']:,} accounts)")
