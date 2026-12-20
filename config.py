"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

config.py: loads settings and API keys from .env
"""

import os
import secrets

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class Config:
    # Flask
    # A weak or placeholder value is replaced by a random one for this run
    _secret = os.getenv("FLASK_SECRET_KEY", "")
    SECRET_KEY = _secret if len(_secret) >= 32 and "change-me" not in _secret else secrets.token_hex(32)
    DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

    # Storage
    # "or" also covers an empty DATABASE_PATH= line in .env
    DATABASE_PATH = os.getenv("DATABASE_PATH") or os.path.join(BASE_DIR, "geothreat.db")

    # OSINT sources
    HIBP_USER_AGENT = os.getenv("HIBP_USER_AGENT", "GeoThreatLens-OSINT")
    SSLLABS_EMAIL = os.getenv("SSLLABS_EMAIL", "")
    SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
    NVD_API_KEY = os.getenv("NVD_API_KEY", "")
    DEHASHED_EMAIL = os.getenv("DEHASHED_EMAIL", "")
    DEHASHED_API_KEY = os.getenv("DEHASHED_API_KEY", "")

    # AI narrative
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

    # Email alerts
    SMTP_HOST = os.getenv("SMTP_HOST", "")
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER = os.getenv("SMTP_USER", "")
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
