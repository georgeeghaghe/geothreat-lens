"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

i18n.py: interface languages

Adding a language:
  1. add it to LANGUAGES below
  2. pybabel init -i translations/messages.pot -d translations -l <code>
  3. translate translations/<code>/LC_MESSAGES/messages.po
  4. pybabel compile -d translations
"""

import sqlite3

from flask import current_app, request
from flask_babel import gettext

# code -> name written in that language, so people can find their own
LANGUAGES = {
    "en": "English",
    "fr": "Français",
}
RTL_LANGUAGES = {"ar", "fa", "he", "ur"}
DEFAULT_LANGUAGE = "en"
COOKIE = "lang"


def N_(text):
    """Mark a string for translation without translating it yet (picked up by pybabel)."""
    return text


# Values stored in the database stay in English; only their display is translated.
LABELS = [
    # sectors
    N_("Fintech"), N_("Healthcare"), N_("Government"), N_("Retail"), N_("Energy"),
    N_("Education"), N_("Other"),
    # crown jewels
    N_("PII"), N_("Payments"), N_("IP"),
    # dimensions
    N_("Breach history"), N_("Exposed services"), N_("TLS configuration"),
    N_("Known vulnerabilities"), N_("Leaked credentials"),
    # placeholders shown instead of a finding
    N_("Collector arrives in Phase 2"), N_("Not checked in this scan"), N_("No result"),
    # CVSS severities
    N_("Critical"), N_("High"), N_("Medium"), N_("Low"), N_("None"),
]

RISK_LABELS = {
    "low": N_("Low risk"),
    "medium": N_("Medium risk"),
    "high": N_("High risk"),
    "pending": N_("Not scored yet"),
}


SETTING_KEY = "ui_language"


def saved_language():
    """Language chosen on this install. Stored in the local database so it holds
    whichever address or browser is used (localhost, 127.0.0.1, another browser)."""
    try:
        conn = sqlite3.connect(current_app.config["DATABASE_PATH"])
        try:
            row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (SETTING_KEY,)).fetchone()
        finally:
            conn.close()
        return row[0] if row and row[0] in LANGUAGES else None
    except sqlite3.Error:
        return None


def save_language(code):
    conn = sqlite3.connect(current_app.config["DATABASE_PATH"])
    try:
        conn.execute("INSERT INTO app_meta(key, value) VALUES(?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (SETTING_KEY, code))
        conn.commit()
    finally:
        conn.close()


def select_locale():
    """Cookie first, then the language saved on this install, then the browser's preference."""
    chosen = request.cookies.get(COOKIE)
    if chosen in LANGUAGES:
        return chosen
    return saved_language() or request.accept_languages.best_match(list(LANGUAGES)) or DEFAULT_LANGUAGE


def label(text):
    """Translate a stored English value such as a sector name."""
    return gettext(text) if text else text


def risk_label(level):
    return gettext(RISK_LABELS.get(level, RISK_LABELS["pending"]))


def text_direction(code):
    return "rtl" if code in RTL_LANGUAGES else "ltr"


# Age bands for dated events such as breaches (decision 11 Dec)
BAND_LABELS = {
    "recent": N_("Last 12 months"),
    "mid": N_("1 to 3 years ago"),
    "older": N_("3 to 5 years ago"),
    "history": N_("Over 5 years: history only"),
    "unknown": N_("Date unknown"),
}


def band_label(band):
    """Translated label for an age band key."""
    return label(BAND_LABELS.get(band, BAND_LABELS["unknown"]))
