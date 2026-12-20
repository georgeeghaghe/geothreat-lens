"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ai/settings.py: which AI provider to use, stored on this computer only

Saved in the local database (app_meta table, keys starting with "ai.").
API keys are encrypted before they are saved (see security.py), never shown
back in full, never exported and never logged.
A key in the .env file (OPENAI_API_KEY, ANTHROPIC_API_KEY, GEMINI_API_KEY,
MISTRAL_API_KEY) is used when no key was saved in the app.
"""

import os

import security
from ai.providers import PROVIDERS

ENV_KEYS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
            "gemini": "GEMINI_API_KEY", "mistral": "MISTRAL_API_KEY"}


def _get(conn, key, default=None):
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else default


def _set(conn, key, value):
    if value is None:
        conn.execute("DELETE FROM app_meta WHERE key = ?", (key,))
    else:
        conn.execute("INSERT INTO app_meta(key, value) VALUES(?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def _key(conn, provider):
    """Saved key for a provider, decrypted. '' if none or unreadable."""
    return security.decrypt(_get(conn, f"ai.{provider}.key")) or ""


def encrypt_saved_keys(conn):
    """Encrypt keys saved by older versions in plain text. Safe to run every start."""
    for pid in PROVIDERS:
        value = _get(conn, f"ai.{pid}.key")
        if value and not security.is_encrypted(value):
            _set(conn, f"ai.{pid}.key", security.encrypt(value))


def load(conn):
    """Current settings, with the real key (for calls only, never for templates)."""
    provider = _get(conn, "ai.provider", "ollama")
    if provider not in PROVIDERS:
        provider = "ollama"
    key = _key(conn, provider) or os.getenv(ENV_KEYS.get(provider, ""), "") or ""
    return {
        "provider": provider,
        "model": _get(conn, f"ai.{provider}.model", PROVIDERS[provider]["default_model"]),
        "base_url": _get(conn, "ai.ollama.base_url", PROVIDERS["ollama"]["base_url"]) if provider == "ollama" else "",
        "api_key": key,
    }


def public(conn):
    """Settings safe to show on the page: keys are masked."""
    out = {"provider": load(conn)["provider"], "providers": {}}
    for pid, p in PROVIDERS.items():
        stored = _get(conn, f"ai.{pid}.key")
        saved = security.decrypt(stored) or ""
        env = os.getenv(ENV_KEYS.get(pid, ""), "") if pid in ENV_KEYS else ""
        key = saved or env
        out["providers"][pid] = {
            **p,
            "model": _get(conn, f"ai.{pid}.model", p["default_model"]),
            "base_url": _get(conn, "ai.ollama.base_url", p["base_url"]) if pid == "ollama" else p["base_url"],
            "key_hint": ("…" + key[-4:]) if len(key) >= 8 else ("saved" if key else ""),
            "key_from_env": bool(env and not saved),
            "key_unreadable": bool(stored and not saved),
        }
    return out


def save(conn, provider, model=None, api_key=None, base_url=None, clear_key=False):
    if provider not in PROVIDERS:
        raise ValueError("provider")
    _set(conn, "ai.provider", provider)
    if model is not None:
        _set(conn, f"ai.{provider}.model", model.strip()[:120] or None)
    if provider == "ollama" and base_url is not None:
        _set(conn, "ai.ollama.base_url", base_url.strip()[:200] or None)
    if clear_key:
        _set(conn, f"ai.{provider}.key", None)
    elif api_key:
        _set(conn, f"ai.{provider}.key", security.encrypt(api_key.strip()[:400]))


def config_for(conn, provider, model=None, base_url=None, api_key=None):
    """Settings for a test or model list before saving (form values win, saved key is reused)."""
    cfg = load(conn) if provider == load(conn)["provider"] else None
    saved_key = _key(conn, provider) or os.getenv(ENV_KEYS.get(provider, ""), "") or ""
    return {
        "provider": provider,
        "model": (model if model is not None else (cfg or {}).get("model")) or PROVIDERS[provider]["default_model"],
        "base_url": (base_url or _get(conn, "ai.ollama.base_url") or PROVIDERS["ollama"]["base_url"])
        if provider == "ollama" else "",
        "api_key": api_key or saved_key,
    }
