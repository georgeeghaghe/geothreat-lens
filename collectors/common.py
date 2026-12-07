"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

common.py: helpers shared by every OSINT collector
"""

import re
from urllib.parse import urlparse

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalise_domain(value):
    """Turn user input like 'https://www.Acme.com/login' into 'acme.com'.

    Raises ValueError if the result is not a valid domain name.
    """
    if not value or not value.strip():
        raise ValueError("Enter a vendor domain, for example acmecorp.com")
    text = value.strip().lower()
    if "://" not in text:
        text = "http://" + text
    host = urlparse(text).hostname or ""
    if host.startswith("www."):
        host = host[4:]
    host = host.rstrip(".")
    if not DOMAIN_RE.match(host):
        raise ValueError(f"'{value}' is not a valid domain name")
    return host


def result(source, dimension, score=None, finding="", raw=None, error=None):
    """Standard shape every collector returns, ready to save as a finding."""
    return {
        "source": source,
        "dimension": dimension,
        "score": score,
        "finding": finding,
        "raw": raw or {},
        "error": error,
    }
