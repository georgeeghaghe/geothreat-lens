"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

subdomains.py: attack surface discovery (Layer 1, "surface")

Every public HTTPS certificate is recorded in Certificate Transparency logs.
crt.sh searches those logs, so the names on a vendor's certificates reveal its
subdomains (dev., staging., vpn., old-portal. ...) without touching the vendor.

1. Ask crt.sh for every certificate issued for *.domain (free, no key).
2. Keep real hostnames of this domain, drop wildcards and duplicates.
3. Resolve each name in DNS; only names that still resolve are "live".
4. Note when the newest certificate seen for a live name has expired, and
   flag names that suggest non-production or admin systems.

The live hosts are then handed to the Shodan collector, so every exposed port
and CVE is reported against the subdomain it belongs to.

Run on its own:  python -m collectors.subdomains esaip.org
"""

import ipaddress
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime

import requests

from collectors.common import normalise_domain, result

API = "https://crt.sh/"
TIMEOUT = 45
MAX_NAMES = 300          # names taken from the logs before DNS checks
MAX_LIVE = 50            # live subdomains kept for deeper checks

# Words in a hostname that usually mean the system was not meant for the public
SENSITIVE_WORDS = {
    "dev", "develop", "test", "testing", "staging", "stage", "stg", "uat", "qa", "preprod", "sandbox",
    "demo", "old", "legacy", "backup", "bak", "admin", "internal", "intranet", "vpn", "remote",
    "rdp", "citrix", "jenkins", "gitlab", "git", "jira", "grafana", "kibana", "phpmyadmin", "db", "sql",
}
LABEL_RE = re.compile(r"^[a-z0-9-]{1,63}$")


CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
RETRY_WAITS = (3, 8)     # seconds between crt.sh attempts: it is often overloaded for a moment


def _crtsh(domain, session):
    resp = session.get(API, params={"q": f"%.{domain}", "output": "json"},
                       headers={"User-Agent": "GeoThreatLens-OSINT"}, timeout=TIMEOUT)
    resp.raise_for_status()
    try:
        return resp.json() or []
    except ValueError:
        return []


def _certspotter(domain, session):
    """Cert Spotter (SSLMate) free API, same Certificate Transparency logs, in crt.sh's shape."""
    resp = session.get(CERTSPOTTER, params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                       headers={"User-Agent": "GeoThreatLens-OSINT"}, timeout=TIMEOUT)
    resp.raise_for_status()
    return [{"name_value": "\n".join(i.get("dns_names") or []), "not_after": i.get("not_after") or ""}
            for i in resp.json() or []]


def fetch_ct(domain, session, sleep=time.sleep):
    """Certificate log entries -> (entries, source). crt.sh first (3 tries), then Cert Spotter.

    Raises requests.RequestException only if every source failed.
    """
    errors = []
    for wait in RETRY_WAITS + (None,):
        try:
            return _crtsh(domain, session), "crt.sh"
        except requests.RequestException as e:
            errors.append(f"crt.sh: {e}")
            if wait:
                sleep(wait)
    try:
        return _certspotter(domain, session), "Cert Spotter"
    except (requests.RequestException, ValueError) as e:
        errors.append(f"Cert Spotter: {e}")
    raise requests.RequestException(" | ".join(errors[-2:]))


def parse_ct(entries, domain):
    """Returns ({hostname: newest expiry}, {wildcard parent: newest expiry}).

    A wildcard certificate such as *.acme.com covers every name one level below
    acme.com, so a host whose own certificate looks expired may still be served
    a valid wildcard one. Keeping wildcard expiries avoids that false alarm.
    """
    names, wildcards = {}, {}
    for e in entries:
        not_after = (e.get("not_after") or "")[:10]
        for raw in str(e.get("name_value") or "").splitlines():
            name = raw.strip().lower().rstrip(".")
            if name.startswith("*.") and (name[2:] == domain or name[2:].endswith("." + domain)):
                parent = name[2:]
                if not_after and not_after > (wildcards.get(parent) or ""):
                    wildcards[parent] = not_after
                continue
            if not name or name.startswith("*.") or "@" in name:
                continue
            if name != domain and not name.endswith("." + domain):
                continue
            if not all(LABEL_RE.match(label) for label in name.split(".")):
                continue
            if not_after and not_after > (names.get(name) or ""):
                names[name] = not_after
            else:
                names.setdefault(name, None)
    return names, wildcards


def best_expiry(host, names, wildcards):
    """Latest expiry among the host's own certificates and a wildcard that covers it."""
    own = names.get(host) or ""
    parent = host.split(".", 1)[1] if "." in host else ""
    wild = wildcards.get(parent) or ""
    best = max(own, wild)
    return best or None, bool(wild) and wild >= own


def resolve(host):
    ips = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            for info in socket.getaddrinfo(host, None, family, proto=socket.IPPROTO_TCP):
                ip = info[4][0].split("%")[0]
                try:
                    if ipaddress.ip_address(ip).is_global and ip not in ips:
                        ips.append(ip)
                except ValueError:
                    pass
        except (socket.gaierror, OSError):
            continue
    return ips


SENSITIVE_FRAGMENTS = ("admin", "adm", "dev", "test", "stag", "vpn", "phish", "backup", "intranet")


# Ordinary English and French words that contain a fragment above but say nothing
# about the system (devenir = "to become", devis = "quote", attestation...).
COMMON_WORDS = {"devenir", "devis", "device", "devices", "developpement", "latest", "contest", "contests", "protest",
                "testimonial", "testimonials", "attestation", "attestations", "admission", "admissions",
                "stagiaire", "stagiaires", "advance", "advanced"}


def sensitive_words(host, domain):
    sub = host[: -len(domain)].rstrip(".")
    parts = set(p for p in re.split(r"[.-]", sub) if p)
    found = set(parts & SENSITIVE_WORDS)
    for p in parts:
        if p in COMMON_WORDS:
            continue
        for frag in SENSITIVE_FRAGMENTS:
            if frag in p and p not in SENSITIVE_WORDS:
                found.add(frag)
    return sorted(found)


def collect(domain, session=None, resolver=resolve, today=None, sleep=time.sleep):
    """Discover live subdomains. Never raises: errors are returned."""
    http = session or requests.Session()
    today = today or date.today()
    try:
        domain = normalise_domain(domain)
        entries, ct_source = fetch_ct(domain, http, sleep)
        names, wildcards = parse_ct(entries, domain)
    except ValueError as e:
        return result("crtsh", "surface", error=str(e))
    except requests.RequestException as e:
        return result("crtsh", "surface", error=f"Certificate logs unavailable (crt.sh and Cert Spotter both failed; "
                                                f"try again later): {str(e)[:200]}")

    candidates = sorted(names, key=lambda n: (n.count("."), n))[:MAX_NAMES]
    if domain not in candidates:
        candidates.insert(0, domain)
    with ThreadPoolExecutor(max_workers=16) as pool:
        resolved = dict(zip(candidates, pool.map(resolver, candidates)))

    hosts = []
    for name in candidates:
        ips = resolved.get(name) or []
        if not ips:
            continue
        expiry, via_wildcard = best_expiry(name, names, wildcards)
        expired = bool(expiry) and expiry < today.isoformat()
        hosts.append({
            "host": name,
            "ips": ips[:4],
            "cert_expiry": expiry,
            "cert_wildcard": via_wildcard,
            "cert_expired": expired,
            "sensitive": sensitive_words(name, domain),
        })
    live = hosts[:MAX_LIVE]
    summary = {
        "names_in_logs": len(names),
        "live_count": len(hosts),
        "hosts": live,
        "truncated": len(hosts) > MAX_LIVE,
        "expired_certs": [h["host"] for h in live if h["cert_expired"]],
        "sensitive_hosts": [h["host"] for h in live if h["sensitive"]],
        "ct_source": ct_source,
    }
    return result("crtsh", "surface", None, describe(summary), summary)


def describe(s):
    text = f"{s['live_count']} live host{'s' if s['live_count'] != 1 else ''} out of {s['names_in_logs']} names in certificate logs"
    extra = []
    if s["sensitive_hosts"]:
        extra.append(f"{len(s['sensitive_hosts'])} look non-public (e.g. {s['sensitive_hosts'][0]})")
    if s["expired_certs"]:
        extra.append(f"{len(s['expired_certs'])} with an expired certificate")
    return text + ("; " + "; ".join(extra) if extra else "")


if __name__ == "__main__":
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else "esaip.org"
    print(f"Searching certificate logs for {target} (crt.sh can take up to a minute)...")
    print(json.dumps(collect(target), indent=2))
