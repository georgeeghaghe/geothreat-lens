"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

collectors/posture.py: public security settings anyone can read

Four passive checks, each recorded with the exact value observed, when it was
observed, and a command anyone can run to see the same thing:

  Website headers  one normal HTTPS page request to the main domain: HSTS,
                   Content-Security-Policy, clickjacking protection, nosniff
  Email spoofing   public DNS: SPF and DMARC records; DKIM keys for common
                   selectors (a missing key is never reported as a problem,
                   because selectors cannot all be guessed from outside)
  DNSSEC           public DNS: is the domain signed and validated
  security.txt     /.well-known/security.txt: is there a way to report flaws

DNS is read through DNS-over-HTTPS (Cloudflare, Google as fallback), so it
works the same on every computer and behind proxies. Web requests only go to
public internet addresses (security.connect_public), never into a private network.
"""

import http.client
import re
import ssl
from datetime import datetime, timezone

import requests

import scoring
import security
from collectors.common import result

TIMEOUT = 8
UA = "GeoThreatLens-OSINT (passive security check; https://github.com/georgeeghaghe/geothreat-lens)"
DOH = ["https://cloudflare-dns.com/dns-query", "https://dns.google/resolve"]
DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "s2", "mail", "dkim", "smtp"]
HSTS_MIN = 15552000          # 180 days, the usual minimum (and required for browser preload lists)
TYPES = {"A": 1, "NS": 2, "TXT": 16, "DS": 43, "MX": 15}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


# ---------------------------------------------------------------- DNS
def dns(name, rtype):
    """DNS over HTTPS -> {"answers": [str], "ad": bool, "status": int}. Raises if no resolver answers."""
    last = None
    for url in DOH:
        try:
            r = requests.get(url, params={"name": name, "type": rtype},
                             headers={"accept": "application/dns-json", "User-Agent": UA}, timeout=TIMEOUT)
            r.raise_for_status()
            data = r.json()
            want = TYPES[rtype]
            answers = [a.get("data", "") for a in data.get("Answer") or [] if a.get("type") == want]
            return {"answers": answers, "ad": bool(data.get("AD")), "status": data.get("Status", 0)}
        except (requests.RequestException, ValueError) as e:
            last = e
    raise RuntimeError(f"DNS lookup failed: {last}")


def _txt(value):
    """'"v=spf1 " "include:x -all"' -> 'v=spf1 include:x -all'"""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
    return "".join(parts) if parts else value.strip('"')


def dns_link(name, rtype):
    return f"https://dns.google/query?name={name}&rr_type={rtype}"


# ---------------------------------------------------------------- web
def https_get(host, path="/"):
    """One normal HTTPS GET to a public address. Returns (status, {header: value}, body_text)."""
    raw = security.connect_public(host, 443, TIMEOUT)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # certificates are judged by collectors/certs.py
    ctx.verify_mode = ssl.CERT_NONE
    try:
        tls = ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise
    conn = http.client.HTTPSConnection(host, 443, timeout=TIMEOUT)
    conn.sock = tls
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
        resp = conn.getresponse()
        body = resp.read(32768).decode("utf-8", "replace")
        headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, headers, body
    finally:
        conn.close()


def fetch_page(domain, path="/", hops=4):
    """Follow HTTPS redirects that stay on the vendor's own domain. -> (url, status, headers, body)."""
    host = domain
    for _ in range(hops):
        status, headers, body = https_get(host, path)
        loc = headers.get("location")
        if status in (301, 302, 303, 307, 308) and loc:
            m = re.match(r"https://([^/:]+)(?::443)?(/.*)?$", loc)
            if m and (m.group(1) == domain or m.group(1).endswith("." + domain)):
                host, path = m.group(1).lower(), m.group(2) or "/"
                continue
        return f"https://{host}{path}", status, headers, body
    return f"https://{host}{path}", status, headers, body


# ---------------------------------------------------------------- checks
def _item(cid, status, observed, command, link=None, severity="info", **extra):
    return {"id": cid, "status": status, "observed": observed, "command": command, "link": link,
            "severity": severity, **extra}


def clickjacking(xfo, csp, cmd):
    """Only DENY, SAMEORIGIN or a CSP frame-ancestors rule protect today.
    'ALLOW-FROM' is ignored by all current browsers, so it protects nothing."""
    fa = re.search(r"frame-ancestors\s+([^;]+)", csp or "", re.I)
    if fa:
        rule = fa.group(1).strip()
        if rule == "*" or "*" in rule.split():
            return _item("clickjacking", "issue", f"CSP frame-ancestors allows any site: {rule}", cmd, severity="low")
        return _item("clickjacking", "ok", f"CSP frame-ancestors {rule}", cmd)
    value = (xfo or "").strip()
    if value.upper() in ("DENY", "SAMEORIGIN"):
        return _item("clickjacking", "ok", f"X-Frame-Options: {value}", cmd)
    if value.upper().startswith("ALLOW-FROM"):
        return _item("clickjacking", "issue", f"X-Frame-Options: {value} is ignored by current browsers, so the site can "
                                              f"be framed by any site (use CSP frame-ancestors instead)", cmd, severity="low")
    if value:
        return _item("clickjacking", "issue", f"X-Frame-Options has an invalid value ({value[:60]}), so browsers ignore it",
                     cmd, severity="low")
    return _item("clickjacking", "issue", "No X-Frame-Options header and no CSP frame-ancestors", cmd, severity="low")


def check_headers(domain):
    try:
        url, status, h, _body = fetch_page(domain)
    except (OSError, http.client.HTTPException):
        url, status, h, _body = fetch_page(domain)       # one retry: slow shared hosting often answers the second time
    cmd = f"curl -sI https://{domain}/"
    out = []
    hsts = h.get("strict-transport-security")
    if not hsts:
        out.append(_item("hsts", "issue", "No Strict-Transport-Security header", cmd, severity="medium"))
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < HSTS_MIN:
            out.append(_item("hsts", "issue", f"Strict-Transport-Security: {hsts} (max-age under 180 days)", cmd,
                             severity="low"))
        else:
            out.append(_item("hsts", "ok", f"Strict-Transport-Security: {hsts}", cmd))
    csp = h.get("content-security-policy")
    out.append(_item("csp", "ok", f"Content-Security-Policy: {csp[:160]}", cmd) if csp else
               _item("csp", "issue", "No Content-Security-Policy header", cmd, severity="low"))
    out.append(clickjacking(h.get("x-frame-options"), csp, cmd))
    nosniff = (h.get("x-content-type-options") or "").lower()
    out.append(_item("nosniff", "ok", "X-Content-Type-Options: nosniff", cmd) if nosniff == "nosniff" else
               _item("nosniff", "issue", "No X-Content-Type-Options: nosniff header", cmd, severity="low"))
    seen = {k: h[k] for k in ("strict-transport-security", "content-security-policy", "x-frame-options",
                              "x-content-type-options", "referrer-policy", "server") if k in h}
    return out, {"url": url, "status": status, "headers": seen}


def check_email(domain):
    out = []
    spf = [t for t in (_txt(a) for a in dns(domain, "TXT")["answers"]) if t.lower().startswith("v=spf1")]
    cmd = f"nslookup -type=TXT {domain}"
    if not spf:
        out.append(_item("spf", "issue", "No SPF record", cmd, dns_link(domain, "TXT"), severity="high"))
    elif len(spf) > 1:
        out.append(_item("spf", "issue", f"{len(spf)} SPF records (only one is allowed, so SPF fails): " +
                         " | ".join(spf), cmd, dns_link(domain, "TXT"), severity="high"))
    else:
        rec = spf[0]
        tail = re.search(r"([+?~-]?)all\b", rec)
        q = tail.group(1) if tail else None
        if q in ("", "+"):
            out.append(_item("spf", "issue", f"SPF allows anyone to send ('+all'): {rec}", cmd,
                             dns_link(domain, "TXT"), severity="high"))
        elif q == "?" or tail is None:
            out.append(_item("spf", "issue", f"SPF does not reject other senders: {rec}", cmd,
                             dns_link(domain, "TXT"), severity="medium"))
        else:
            out.append(_item("spf", "ok", f"SPF: {rec}", cmd, dns_link(domain, "TXT")))

    dname = f"_dmarc.{domain}"
    dmarc = [t for t in (_txt(a) for a in dns(dname, "TXT")["answers"]) if t.lower().startswith("v=dmarc1")]
    cmd = f"nslookup -type=TXT {dname}"
    if not dmarc:
        out.append(_item("dmarc", "issue", "No DMARC record", cmd, dns_link(dname, "TXT"), severity="medium"))
    else:
        rec = dmarc[0]
        pm = re.search(r"\bp\s*=\s*(\w+)", rec, re.I)
        policy = (pm.group(1).lower() if pm else "none")
        pct = re.search(r"\bpct\s*=\s*(\d+)", rec, re.I)
        if policy == "none":
            out.append(_item("dmarc", "issue", f"DMARC only monitors (p=none), fake emails are still delivered: {rec}",
                             cmd, dns_link(dname, "TXT"), severity="medium"))
        elif pct and int(pct.group(1)) < 100:
            out.append(_item("dmarc", "issue", f"DMARC applies to only {pct.group(1)}% of email: {rec}", cmd,
                             dns_link(dname, "TXT"), severity="low"))
        else:
            out.append(_item("dmarc", "ok", f"DMARC p={policy}: {rec}", cmd, dns_link(dname, "TXT")))

    found = []
    for sel in DKIM_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        try:
            if any("p=" in _txt(a) for a in dns(name, "TXT")["answers"]):
                found.append(sel)
        except RuntimeError:
            break
    if found:
        name = f"{found[0]}._domainkey.{domain}"
        out.append(_item("dkim", "ok", f"DKIM key published for selector(s): {', '.join(found)}",
                         f"nslookup -type=TXT {name}", dns_link(name, "TXT")))
    else:
        out.append(_item("dkim", "unknown", "No DKIM key under common selector names (it may exist under another name)",
                         None))
    return out


def check_dnssec(domain):
    ds = dns(domain, "DS")
    a = dns(domain, "A")
    cmd = f"nslookup -type=DS {domain}"
    if ds["answers"] and a["ad"]:
        return [_item("dnssec", "ok", "Domain is signed with DNSSEC and validates", cmd, dns_link(domain, "DS"))]
    if ds["answers"]:
        return [_item("dnssec", "issue", "DNSSEC record published but answers do not validate", cmd,
                      dns_link(domain, "DS"), severity="medium")]
    return [_item("dnssec", "issue", "Domain is not signed with DNSSEC (no DS record)", cmd,
                  dns_link(domain, "DS"), severity="low")]


def check_security_txt(domain, today=None):
    path = "/.well-known/security.txt"
    cmd = f"curl -s https://{domain}{path}"
    link = f"https://{domain}{path}"
    # A site that cannot be reached proves nothing about security.txt: the error is
    # raised so the group shows as "not checked", never as missing.
    url, status, h, body = fetch_page(domain, path)
    ctype = (h.get("content-type") or "").lower()
    contact = re.search(r"^\s*Contact:\s*(\S+)", body, re.I | re.M)
    if status == 404:
        return [_item("security_txt", "issue", "No security.txt: the file does not exist (HTTP 404)", cmd, link,
                      severity="low")]
    if status != 200:
        return [_item("security_txt", "issue", f"No security.txt: the server answered HTTP {status}", cmd, link,
                      severity="low")]
    if "html" in ctype or body.lstrip()[:1] == "<":
        return [_item("security_txt", "issue", "No security.txt: the address returns a web page instead of the "
                                               "text file (HTTP 200)", cmd, link, severity="low")]
    if not contact:
        return [_item("security_txt", "issue", "security.txt exists but has no Contact line, so nobody can be "
                                               "reached (RFC 9116)", cmd, link, severity="low")]
    exp = re.search(r"^\s*Expires:\s*(\S+)", body, re.I | re.M)
    if exp:
        try:
            when = datetime.fromisoformat(exp.group(1).replace("Z", "+00:00"))
            if when < (today or datetime.now(timezone.utc)):
                return [_item("security_txt", "issue", f"security.txt expired on {exp.group(1)[:10]}", cmd, link,
                              severity="low")]
        except ValueError:
            pass
    return [_item("security_txt", "ok", f"security.txt published, contact {contact.group(1)}", cmd, link)]


GROUPS = (("headers", check_headers), ("email", check_email), ("dnssec", check_dnssec),
          ("security_txt", check_security_txt))


def collect(domain):
    """Run the four passive checks. Each group fails on its own without stopping the others."""
    try:
        items, errors, page = [], {}, None
        for name, fn in GROUPS:
            try:
                got = fn(domain)
                if name == "headers":
                    got, page = got
                items += got
            except Exception as e:  # noqa: BLE001  one failed lookup must not lose the others
                errors[name] = str(e)[:160]
        if not items:
            return result("posture", "posture", error="Security settings could not be read: " +
                          "; ".join(errors.values()))
        issues = [i for i in items if i["status"] == "issue"]
        finding = (f"{len(issues)} security settings missing or weak (e.g. {issues[0]['observed'][:80]})"
                   if issues else "Website, email and DNS security settings in place")
        return result("posture", "posture", scoring.posture_score({"checks": items}), finding,
                      {"checks": items, "errors": errors, "page": page, "checked_at": _now()})
    except Exception as e:  # noqa: BLE001
        return result("posture", "posture", error=f"Security settings check failed: {e}")
