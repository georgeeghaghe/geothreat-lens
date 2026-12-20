"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

checks.py: "What we checked", one clear answer per check, even when nothing is wrong

Each check returns a status:
  issue        something was found (with the count and details)
  clean        the source answered and nothing was found
  not_checked  the source failed or was not part of this scan

So a report can say "No expired certificates on 42 live subdomains" instead of
saying nothing, and never confuses "clean" with "not checked".
"""

from datetime import date


def N_(text):
    return text


def _dim(dims, key):
    d = (dims or {}).get(key) or {}
    ev = d.get("evidence") or {}
    ok = d.get("score") is not None and not d.get("error") and bool(ev)   # no stored details = not checked
    return ok, ev


def run(dims, today=None):
    today = today or date.today()
    out = []

    def add(key, status, text, **params):
        out.append({"key": key, "status": status, "text": text, "params": params})

    # Certificates on the main domain (SSL Labs)
    ok, tls = _dim(dims, "tls")
    if not ok:
        add("cert_main", "not_checked", N_("Main website certificate: not checked (source unavailable)."))
        add("cert_trust", "not_checked", N_("Untrusted certificates: not checked (source unavailable)."))
        add("tls_weak", "not_checked", N_("Weak TLS protocols: not checked (source unavailable)."))
    else:
        eps = tls.get("endpoints") or []
        if not eps:
            add("cert_main", "not_checked", N_("Main website certificate: not reported by the source."))
            return _rest(dims, today, out, add)
        certs = [e.get("certificate") or {} for e in eps if e.get("certificate")]
        trusted = [c for c in certs if c.get("trusted")] or certs     # the real site certificate first
        expiries = sorted(c["expires"] for c in trusted if c.get("expires"))
        if expiries:
            soonest = expiries[0]
            days = (date.fromisoformat(soonest) - today).days
            if days < 0:
                add("cert_main", "issue", N_("Main website certificate EXPIRED on %(date)s."), date=soonest)
            elif days <= 14:
                add("cert_main", "issue", N_("Main website certificate expires soon: %(date)s (%(days)s days)."),
                    date=soonest, days=days)
            else:
                add("cert_main", "clean", N_("Main website certificate valid until %(date)s (%(days)s days left)."),
                    date=soonest, days=days)
        else:
            add("cert_main", "not_checked", N_("Main website certificate: expiry date not reported by the source."))
        bad = [e.get("ip") for e in eps if (e.get("certificate") or {}).get("trusted") is False]
        if bad:
            add("cert_trust", "issue", N_("Untrusted certificate on %(n)s of %(total)s addresses: %(list)s."),
                n=len(bad), total=len(eps), list=", ".join(bad))
        else:
            add("cert_trust", "clean", N_("All %(total)s addresses present a trusted certificate."), total=len(eps))
        weak = sorted({p for e in eps for p in e.get("weak_protocols") or []})
        if weak:
            add("tls_weak", "issue", N_("Weak TLS protocols still enabled: %(list)s."), list=", ".join(weak))
        else:
            add("tls_weak", "clean", N_("No weak TLS protocols (TLS 1.0 or 1.1) enabled."))

    return _rest(dims, today, out, add)


def _rest(dims, today, out, add):
    # Certificates actually presented by every host (live HTTPS check)
    cd = (dims or {}).get("certs") or {}
    rows = (cd.get("evidence") or {}).get("hosts")
    if rows:
        answering = [r for r in rows if r["status"] not in ("no_https", "not_public")]
        for status, text in (
            ("expired", N_("Expired certificate on %(n)s hosts: %(list)s.")),
            ("name_mismatch", N_("Certificate for the wrong name on %(n)s hosts: %(list)s.")),
            ("untrusted", N_("Untrusted certificate on %(n)s hosts: %(list)s.")),
            ("chain_incomplete", N_("Incomplete certificate chain on %(n)s hosts (most browsers repair it; apps and older systems fail): %(list)s.")),
            ("expiring", N_("Certificate expiring within 14 days on %(n)s hosts: %(list)s.")),
        ):
            bad = [r["host"] for r in rows if r["status"] == status]
            if bad:
                add("cert_host_" + status, "issue", text, n=len(bad), list=", ".join(bad[:10]))
        valid = [r["host"] for r in rows if r["status"] == "valid"]
        if len(valid) == len(answering):
            add("cert_hosts", "clean", N_("Valid certificate on all %(n)s hosts that answer HTTPS (checked one by one)."),
                n=len(valid))
        else:
            add("cert_hosts", "issue", N_("%(ok)s of %(n)s hosts that answer HTTPS present a valid certificate."),
                ok=len(valid), n=len(answering))
    elif cd.get("error"):
        add("cert_hosts", "not_checked", N_("Certificates per host: not checked (connection check failed)."))

    # Subdomains (certificate transparency logs)
    surf = ((dims or {}).get("surface") or {})
    hosts = (surf.get("evidence") or {}).get("hosts")
    if surf.get("error") or hosts is None:
        if not rows:
            add("cert_expired", "not_checked", N_("Expired certificates on subdomains: not checked (source unavailable)."))
        add("subdomains", "not_checked", N_("Non-public subdomains: not checked (source unavailable)."))
    else:
        expired = [h["host"] for h in hosts if h.get("cert_expired")]
        if rows:
            pass                       # the live per-host check above is more exact than the logs
        elif expired:
            add("cert_expired", "issue", N_("Expired certificates on %(n)s of %(total)s live subdomains: %(list)s."),
                n=len(expired), total=len(hosts), list=", ".join(expired[:8]))
        else:
            add("cert_expired", "clean", N_("No expired certificates on the %(total)s live subdomains."), total=len(hosts))
        if rows and not any(r["status"] == "expired" for r in rows):
            add("cert_expired", "clean", N_("No expired certificates on the %(total)s hosts checked."), total=len(rows))
        sens = [h["host"] for h in hosts if h.get("sensitive")]
        if sens:
            add("subdomains", "issue", N_("%(n)s live subdomains look non-public (admin, test, VPN...): %(list)s."),
                n=len(sens), list=", ".join(sens[:8]))
        else:
            add("subdomains", "clean", N_("No live subdomain looks like an admin, test or internal system."))

    # Vulnerabilities (NVD + CISA KEV)
    ok, cv = _dim(dims, "cves")
    if not ok:
        add("cves", "not_checked", N_("Known vulnerabilities: not checked (source unavailable)."))
    else:
        everything = cv.get("cves") or []
        items = [c for c in everything if (c.get("match") or {}).get("status") != "unlikely"]
        aside = len(everything) - len(items)
        kev = [c["id"] for c in items if c.get("kev")]
        serious = [c["id"] for c in items if (c.get("cvss") or 0) >= 7]
        if kev:
            add("cves", "issue", N_("%(n)s actively exploited vulnerabilities (CISA list): %(list)s."),
                n=len(kev), list=", ".join(kev[:6]))
        elif serious:
            add("cves", "issue", N_("%(n)s high or critical vulnerabilities, none on the CISA exploited list: %(list)s."),
                n=len(serious), list=", ".join(serious[:6]))
        else:
            add("cves", "clean", N_("No high, critical or actively exploited vulnerabilities in the software seen."))
        if aside:
            add("cves_aside", "clean", N_("%(n)s suggested vulnerabilities set aside: NVD lists them for other products or "
                                          "versions than those seen on the servers."), n=aside)

    # Risky open ports (Shodan)
    ok, ports = _dim(dims, "ports")
    if not ok:
        add("ports", "not_checked", N_("Risky open ports: not checked (source unavailable)."))
    else:
        risky = [f"{r.get('service')} ({r['port']}) on {(h.get('names') or [h.get('ip')])[0]}"
                 for h in ports.get("hosts") or [] if not h.get("shared") for r in h.get("risky") or []]
        if risky:
            add("ports", "issue", N_("%(n)s risky services open to the internet: %(list)s."),
                n=len(risky), list=", ".join(risky[:6]))
        else:
            add("ports", "clean", N_("No risky services (remote desktop, databases, file sharing...) open to the internet."))
        import fixes
        ai = [f"{r.get('service')} ({r['port']}) on {(h.get('names') or [h.get('ip')])[0]}"
              for h in ports.get("hosts") or [] if not h.get("shared")
              for r in h.get("risky") or [] if r["port"] in fixes.AI_PORTS]
        if ai:
            add("ai_exposure", "issue", N_("%(n)s AI services open to the internet: %(list)s."), n=len(ai), list=", ".join(ai[:6]))
        else:
            add("ai_exposure", "clean", N_("No exposed AI services (Ollama, Ray, vector databases...) seen."))

    # Breaches (HIBP)
    ok, br = _dim(dims, "breach")
    if not ok:
        add("breaches", "not_checked", N_("Known data breaches: not checked (source unavailable)."))
    else:
        items = br.get("breaches") or []
        if items:
            latest = max((b.get("date") or "" for b in items), default="")
            add("breaches", "issue", N_("%(n)s known data breaches, most recent on %(date)s."), n=len(items), date=latest)
        else:
            add("breaches", "clean", N_("No known data breaches for this domain."))

    # Stolen logins (Hudson Rock infostealer data)
    ok, cr = _dim(dims, "credentials")
    if not ok:
        add("logins", "not_checked", N_("Stolen logins: not checked (source unavailable)."))
    else:
        staff, users = cr.get("employees") or 0, cr.get("users") or 0
        if staff or users:
            add("logins", "issue", N_("Exposure indicator: %(staff)s staff and %(users)s customer logins found in "
                                      "infostealer data (Hudson Rock, queried %(when)s). Shows infected computers, "
                                      "not a proven breach of the vendor."),
                staff=staff, users=users, when=cr.get("queried_at") or "-")
        else:
            add("logins", "clean", N_("No stolen staff or customer logins found in infostealer data."))

    _posture(dims, add)
    _lookalike(dims, add)
    _abuse(dims, add)
    return out


def _abuse(dims, add):
    d = (dims or {}).get("abuse") or {}
    rows = (d.get("evidence") or {}).get("addresses")
    if d.get("error") or not rows:
        add("abuse", "not_checked", N_("Abuse reports: not checked (no AbuseIPDB key, or source unavailable)."))
        return
    bad = [r for r in rows if r.get("reports")]
    if bad:
        shared = sum(1 for r in bad if r.get("shared"))
        add("abuse", "issue", N_("%(n)s of %(total)s vendor addresses reported for abuse in the last 90 days "
                                 "(%(shared)s on shared hosting): %(list)s."),
            n=len(bad), total=len(rows), shared=shared,
            list=", ".join(f"{r['ip']} ({r['score']}%)" for r in bad[:5]))
    else:
        add("abuse", "clean", N_("No abuse reports in the last 90 days for the %(total)s vendor addresses checked."),
            total=len(rows))


def _lookalike(dims, add):
    d = (dims or {}).get("lookalike") or {}
    ev = d.get("evidence") or {}
    if d.get("error") or "checked" not in ev:
        add("lookalike", "not_checked", N_("Look-alike domains: not checked (source unavailable)."))
        return
    found = [f for f in ev.get("found") or [] if not f.get("vendor_owned")]
    bad = [f["domain"] for f in found if f.get("age") != "old"]
    older = len(found) - len(bad)
    if bad:
        add("lookalike", "issue", N_("%(n)s look-alike domains of unknown owner (%(recent)s registered in the last year, "
                                     "%(mail)s can send email): %(list)s."),
            n=len(bad), recent=sum(1 for f in found if f.get("age") == "recent"),
            mail=sum(1 for f in found if f.get("age") != "old" and f.get("mx")), list=", ".join(bad[:6]))
    else:
        add("lookalike", "clean", N_("No recent look-alike domains (%(n)s variants checked; %(older)s older ones "
                                     "probably belong to unrelated organisations)."),
            n=ev.get("checked", 0), older=older)


HEADER_NAMES = {"csp": "Content-Security-Policy", "clickjacking": "clickjacking protection",
                "nosniff": "X-Content-Type-Options"}


def _posture(dims, add):
    """Email, website and DNS security settings (collectors/posture.py)."""
    d = (dims or {}).get("posture") or {}
    items = {i["id"]: i for i in (d.get("evidence") or {}).get("checks") or []}
    if d.get("error") or not items:
        add("email_spoofing", "not_checked", N_("Email spoofing protection: not checked (source unavailable)."))
        return
    mail = [items[k] for k in ("spf", "dmarc") if k in items]
    bad = [i["observed"] for i in mail if i["status"] == "issue"]
    if bad:
        add("email_spoofing", "issue", N_("Email spoofing protection missing or weak: %(list)s."), list="; ".join(bad))
    elif mail:
        add("email_spoofing", "clean", N_("Email spoofing protection in place (SPF and enforced DMARC)."))
    if items.get("dkim", {}).get("status") == "ok":
        add("dkim", "clean", N_("DKIM email signing key published."))
    if "hsts" in items:
        if items["hsts"]["status"] == "issue":
            add("hsts", "issue", N_("Website does not force secure connections (HSTS): %(detail)s."),
                detail=items["hsts"]["observed"])
        else:
            add("hsts", "clean", N_("Website forces secure connections (HSTS)."))
    web = [k for k in ("csp", "clickjacking", "nosniff") if k in items]
    if web:
        missing = [HEADER_NAMES[k] for k in web if items[k]["status"] == "issue"]
        if missing:
            add("web_headers", "issue", N_("Browser security headers missing on the website: %(list)s."),
                list=", ".join(missing))
        else:
            add("web_headers", "clean", N_("Browser security headers in place (CSP, clickjacking protection, nosniff)."))
    if "dnssec" in items:
        if items["dnssec"]["status"] == "issue":
            add("dnssec", "issue", N_("Domain not protected by DNSSEC: %(detail)s."), detail=items["dnssec"]["observed"])
        else:
            add("dnssec", "clean", N_("Domain signed with DNSSEC."))
    if "security_txt" in items:
        if items["security_txt"]["status"] == "issue":
            add("security_txt", "issue", N_("No way to report security flaws (security.txt): %(detail)s."),
                detail=items["security_txt"]["observed"])
        else:
            add("security_txt", "clean", N_("Security contact published (security.txt)."))


def counts(results):
    return {s: sum(1 for r in results if r["status"] == s) for s in ("issue", "clean", "not_checked")}


def summary(results, cards=None):
    """One-line verdict for the top of a report: how many issues need action, and the worst ones."""
    import proof
    c = counts(results)
    sev = {"critical": 0, "high": 0, "medium": 0}
    for card in cards or []:
        sev[card["severity"]] = sev.get(card["severity"], 0) + 1
    return {"issues": c["issue"], "clean": c["clean"], "not_checked": c["not_checked"],
            "critical": sev["critical"], "high": sev["high"], "medium": sev["medium"],
            "top": [r for r in results if r["status"] == "issue"][:4],
            "evidence": proof.tally(cards)}
