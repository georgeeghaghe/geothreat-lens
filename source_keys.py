"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

source_keys.py: API keys for optional data sources (entered on the Settings page)

Stored encrypted in app_meta ("src.<source>.key"), like the AI keys. A key in
.env (for example ABUSEIPDB_API_KEY) is used when none was saved in the app.
"""

import os

import security

SOURCES = {
    "abuseipdb": {"name": "AbuseIPDB", "env": "ABUSEIPDB_API_KEY",
                  "signup": "https://www.abuseipdb.com/register", "free": "1,000 checks a day"},
}


def _get(conn, key):
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def get(conn, source):
    """Real key for a source ('' if none). For collectors only, never for templates."""
    saved = security.decrypt(_get(conn, f"src.{source}.key")) or ""
    return saved or os.getenv(SOURCES[source]["env"], "")


def save(conn, source, api_key=None, clear=False):
    if source not in SOURCES:
        raise ValueError("source")
    name = f"src.{source}.key"
    if clear:
        conn.execute("DELETE FROM app_meta WHERE key = ?", (name,))
    elif api_key and api_key.strip():
        conn.execute("INSERT INTO app_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (name, security.encrypt(api_key.strip()[:200])))


def public(conn):
    out = {}
    for sid, s in SOURCES.items():
        stored = _get(conn, f"src.{sid}.key")
        saved = security.decrypt(stored) or ""
        env = os.getenv(s["env"], "")
        key = saved or env
        out[sid] = {**s, "key_hint": ("…" + key[-4:]) if len(key) >= 8 else ("saved" if key else ""),
                    "key_from_env": bool(env and not saved), "key_unreadable": bool(stored and not saved)}
    return out


def encrypt_saved_keys(conn):
    for sid in SOURCES:
        value = _get(conn, f"src.{sid}.key")
        if value and not security.is_encrypted(value):
            conn.execute("UPDATE app_meta SET value = ? WHERE key = ?", (security.encrypt(value), f"src.{sid}.key"))
