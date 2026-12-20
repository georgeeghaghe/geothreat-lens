"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

collectors/lookalike.py: domains registered to look like the vendor's

Criminals register names such as acme-invoice.com or acrne.com (rn looks like m)
to send fake invoices and bank-detail changes "from" a vendor. SPF and DMARC
only protect the vendor's real domain, not these.

How: generate common look-alike variants of the vendor's domain (swapped or
missing letters, look-alike characters, other extensions, words like
"invoice"), then ask public DNS which of them exist. A variant is reported when
it has an address (A/AAAA) or a mail server (MX). Nothing is sent to these
domains: only DNS questions.

A variant that points to the vendor's own addresses, mail servers or DNS servers
is shown as "probably the vendor's own" (many companies register look-alikes
defensively) and is not reported as a problem.

Each remaining domain gets its registration date from the public registry (RDAP).
A domain registered in the last year is a real warning sign; one registered many
years ago most likely belongs to an unrelated organisation and is listed for
information only. Ownership is never assumed: the finding says "owner unknown".
"""

import secrets
import socket
import string
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone

import requests

from collectors import posture
from collectors.common import normalise_domain, result

MAX_CANDIDATES = 220
MIN_NAME = 4            # shorter look-alikes (abc.org) are almost always unrelated acronyms
SHORT_NAME = 6          # for names this short, "missing letter" variants are other organisations' names
RECENT_DAYS = 365       # registered within a year: warning sign
OLD_DAYS = 730          # registered over two years ago: probably an unrelated owner
RDAP = "https://rdap.org/domain/"
MAX_RDAP = 25
WORKERS = 24
SECOND_LEVEL = {"co.uk", "org.uk", "ac.uk", "com.au", "co.nz", "com.br", "com.ng", "co.za", "co.jp", "com.mx",
                "com.tr", "co.in", "com.sg"}
OTHER_TLDS = ["com", "net", "org", "co", "io", "info", "biz", "eu", "fr", "de", "uk", "online", "site"]
KEYWORDS = ["invoice", "invoices", "billing", "pay", "payment", "secure", "login", "support", "mail", "hr", "group"]
HOMOGLYPHS = {"o": ["0"], "0": ["o"], "l": ["1", "i"], "1": ["l"], "i": ["1", "l"], "e": ["3"], "a": ["4"],
              "s": ["5"], "g": ["q"], "q": ["g"], "u": ["v"], "v": ["u"]}
MULTI = [("m", "rn"), ("rn", "m"), ("w", "vv"), ("vv", "w"), ("d", "cl"), ("cl", "d")]
VALID = set(string.ascii_lowercase + string.digits + "-")


def split(domain):
    """'acme.co.uk' -> ('acme', 'co.uk')"""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL:
        return ".".join(parts[:-2]), ".".join(parts[-2:])
    return ".".join(parts[:-1]), parts[-1]


def variants(domain):
    """[(candidate, how)] most likely first, without the original."""
    name, tld = split(domain)
    if "." in name:                       # sub.acme.com: work on the registrable part only
        name = name.split(".")[-1]
    out = {}

    def add(n, t, how):
        n = n.strip("-")
        if MIN_NAME <= len(n) <= 63 and set(n) <= VALID and "--" not in n:
            cand = f"{n}.{t}"
            if cand != domain and cand not in out:
                out[cand] = how

    for i, ch in enumerate(name):                                 # look-alike characters
        for g in HOMOGLYPHS.get(ch, []):
            add(name[:i] + g + name[i + 1:], tld, "look-alike character")
    for a, b in MULTI:
        if a in name:
            add(name.replace(a, b, 1), tld, "look-alike letters")
    for kw in KEYWORDS:                                           # fraud words
        add(f"{name}-{kw}", tld, "added word")
        add(f"{name}{kw}", tld, "added word")
    for t in OTHER_TLDS:                                          # other extensions
        if t != tld:
            add(name, t, "other extension")
    if len(name) > SHORT_NAME:                                    # missing letter
        for i in range(len(name)):
            add(name[:i] + name[i + 1:], tld, "missing letter")
    for i in range(len(name) - 1):                                # swapped letters
        add(name[:i] + name[i + 1] + name[i] + name[i + 2:], tld, "swapped letters")
    for i, ch in enumerate(name):                                 # doubled letter
        add(name[:i] + ch + name[i:], tld, "doubled letter")
    if "-" in name:
        add(name.replace("-", ""), tld, "hyphen removed")
    add("www" + name, tld, "missing dot")
    return list(out.items())[:MAX_CANDIDATES]


def resolve(host):
    ips = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            for info in socket.getaddrinfo(host, None, family, proto=socket.IPPROTO_TCP):
                ip = info[4][0].split("%")[0]
                if ip not in ips:
                    ips.append(ip)
        except (socket.gaierror, OSError, UnicodeError):
            continue
    return ips


def mx(host):
    try:
        return [a.split()[-1].rstrip(".").lower() for a in posture.dns(host, "MX")["answers"] if a.strip()]
    except RuntimeError:
        return None


def ns(host):
    try:
        return sorted(a.rstrip(".").lower() for a in posture.dns(host, "NS")["answers"] if a.strip())
    except RuntimeError:
        return None


def rdap(host, session=None):
    """Registration date and registrar from the public registry, or {} if unknown."""
    try:
        r = (session or requests).get(RDAP + host, headers={"Accept": "application/rdap+json"}, timeout=10)
        if r.status_code != 200:
            return {}
        data = r.json()
    except (requests.RequestException, ValueError):
        return {}
    out = {}
    for e in data.get("events") or []:
        if e.get("eventAction") == "registration" and e.get("eventDate"):
            out["registered"] = e["eventDate"][:10]
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            for item in ((ent.get("vcardArray") or [None, []])[1] or []):
                if item and item[0] == "fn":
                    out["registrar"] = str(item[3])[:80]
    return out


def age_band(registered, today=None):
    """'recent' (under a year), 'old' (over two years), 'middle' or 'unknown'."""
    try:
        days = ((today or date.today()) - date.fromisoformat(registered)).days
    except (TypeError, ValueError):
        return "unknown"
    return "recent" if days <= RECENT_DAYS else "old" if days > OLD_DAYS else "middle"


def collect(domain, resolver=resolve, mx_lookup=mx, vendor_ips=None, ns_lookup=ns, rdap_lookup=rdap, today=None):
    """Find registered look-alikes. Never raises."""
    try:
        domain = normalise_domain(domain)
        cands = variants(domain)
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            addrs = dict(zip([c for c, _ in cands], pool.map(resolver, [c for c, _ in cands])))
        # Some internet providers answer non-existent names with their own advert server.
        # A random name tells us which addresses to ignore.
        _n, tld = split(domain)
        hijack = set(resolver(f"gtl-nx-{secrets.token_hex(6)}.{tld}"))
        if hijack:
            addrs = {c: [ip for ip in v if ip not in hijack] for c, v in addrs.items()}
        own_ips = set(vendor_ips or resolver(domain))
        own_mx = set(mx_lookup(domain) or [])
        # Mail servers matter most for invoice fraud: ask for MX on every variant that exists,
        # and on the fraud-word variants even without an address (mail-only domains)
        need_mx = [c for c, how in cands if addrs.get(c) or how == "added word"]
        with ThreadPoolExecutor(max_workers=8) as pool:
            mxs = dict(zip(need_mx, pool.map(mx_lookup, need_mx)))
        found = []
        for cand, how in cands:
            ips, mail = addrs.get(cand) or [], mxs.get(cand) or []
            if not ips and not mail:
                continue
            reason = None
            if own_ips & set(ips):
                reason = "points to the vendor's own servers"
            elif own_mx & set(mail) or any(m == domain or m.endswith("." + domain) for m in mail):
                reason = "uses the vendor's own mail servers"
            found.append({"domain": cand, "how": how, "ips": ips[:4], "mx": mail[:4], "vendor_owned": bool(reason),
                          "owned_reason": reason, "command": f"nslookup {cand}",
                          "link": posture.dns_link(cand, "MX" if mail else "A"),
                          "whois": f"https://lookup.icann.org/en/lookup?name={cand}"})

        # Same DNS servers as the vendor: almost always registered by the vendor itself
        own_ns = ns_lookup(domain)
        others = [f for f in found if not f["vendor_owned"]][:MAX_RDAP]
        with ThreadPoolExecutor(max_workers=6) as pool:
            their_ns = list(pool.map(ns_lookup, [f["domain"] for f in others])) if own_ns else [None] * len(others)
            regs = list(pool.map(rdap_lookup, [f["domain"] for f in others]))
        for f, n, reg in zip(others, their_ns, regs):
            if own_ns and n and set(n) == set(own_ns):
                f["vendor_owned"], f["owned_reason"] = True, "uses the vendor's own DNS servers"
            f["registered"] = reg.get("registered")
            f["registrar"] = reg.get("registrar")
            f["age"] = age_band(f["registered"], today)

        suspicious = [f for f in found if not f["vendor_owned"] and f.get("age") != "old"]
        older = [f for f in found if not f["vendor_owned"] and f.get("age") == "old"]
        mail_capable = [f for f in suspicious if f["mx"]]
        recent = [f for f in suspicious if f.get("age") == "recent"]
        if suspicious:
            finding = (f"{len(suspicious)} look-alike domains of unknown owner ({len(recent)} registered in the last "
                       f"year, {len(mail_capable)} can send or receive email), e.g. {suspicious[0]['domain']}")
        else:
            finding = f"No recent look-alike domains among {len(cands)} variants checked"
        if older:
            finding += f"; {len(older)} older ones probably belong to unrelated organisations"
        return result("lookalike", "lookalike", None, finding, {
            "checked": len(cands), "found": found, "suspicious": len(suspicious), "mail_capable": len(mail_capable),
            "recent": len(recent), "older": len(older),
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")})
    except Exception as e:  # noqa: BLE001
        return result("lookalike", "lookalike", error=f"Look-alike domain check failed: {e}")
