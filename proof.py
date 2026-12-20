"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

proof.py: how sure we are about each finding, and how anyone can check it

Every finding from changes.extract() gets:
  confidence  confirmed  we observed it ourselves (TLS handshake, DNS record, HTTP header)
              reported   a trusted third party observed it (Shodan, SSL Labs, HIBP, Hudson Rock)
              possible   inferred, not proven (a CVE matched from a software version
                         may already be patched without the version changing)
  source      who observed it
  checked_at  when (UTC)
  command     a command the vendor can run to see the same thing (None if not applicable)
  links       public records that show the same thing

This is what makes a finding hard to dismiss: the vendor can repeat it in a minute.
"""


def N_(text):
    return text


CONFIDENCE = {
    "confirmed": (N_("Confirmed"), N_("Observed directly by GeoThreatLens.")),
    "reported": (N_("Reported"), N_("Observed by a trusted third-party source.")),
    "possible": (N_("Possible"), N_("Inferred, not proven: from a software version (the vendor may already have patched it) or from a hostname.")),
}
ORDER = ("confirmed", "reported", "possible")


def _p(confidence, source, checked_at, command=None, links=None):
    return {"confidence": confidence, "source": source, "checked_at": checked_at,
            "command": command, "links": [{"label": a, "url": b} for a, b in (links or [])]}


def _when(dims, dim, key="checked_at"):
    d = (dims or {}).get(dim) or {}
    return (d.get("evidence") or {}).get(key) or d.get("checked_at")


def for_finding(f, dims, domain=None):
    """Proof for one finding (dict from changes.extract). Never raises."""
    try:
        return _for(f, dims or {}, domain)
    except Exception:  # noqa: BLE001  missing details must never hide a finding
        return _p("reported", "-", None)


def _for(f, dims, domain):
    kind, key = f["kind"], f["fp"].split("|", 1)[1]
    if kind == "port":
        ip, port = key.rsplit("|", 1)
        return _p("reported", "Shodan InternetDB", _when(dims, "ports"),
                  f"nc -vz {ip} {port}   (Windows: Test-NetConnection {ip} -Port {port})",
                  [("Shodan InternetDB", f"https://internetdb.shodan.io/{ip}"),
                   ("Shodan", f"https://www.shodan.io/host/{ip}")])
    if kind == "cve":
        links = [("NVD", f"https://nvd.nist.gov/vuln/detail/{key}")]
        if f.get("value") == "kev":
            links.append(("CISA KEV", f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={key}"))
        return _p("possible", "Shodan InternetDB + NVD", _when(dims, "cves"), None, links)
    if kind == "tls":
        return _p("reported", "Qualys SSL Labs", _when(dims, "tls"),
                  f"openssl s_client -connect {key}:443 -servername {domain} -tls1_1",
                  [("SSL Labs", f"https://www.ssllabs.com/ssltest/analyze.html?d={domain}&hideResults=on")])
    if kind == "cert-untrusted":
        return _p("reported", "Qualys SSL Labs", _when(dims, "tls"),
                  f"openssl s_client -connect {key}:443 -servername {domain}",
                  [("SSL Labs", f"https://www.ssllabs.com/ssltest/analyze.html?d={domain}&hideResults=on")])
    if kind == "cert-host":
        row = next((r for r in ((dims.get("certs") or {}).get("evidence") or {}).get("hosts") or []
                    if r.get("host") == key), {})
        cert = row.get("cert") or {}
        links = [("crt.sh", cert["crtsh"])] if cert.get("crtsh") else [("crt.sh", f"https://crt.sh/?q={key}")]
        return _p("confirmed", "GeoThreatLens TLS handshake", _when(dims, "certs"),
                  f"openssl s_client -connect {key}:443 -servername {key} </dev/null | openssl x509 -noout -subject -issuer -serial -dates",
                  links)
    if kind == "cert-expired":
        return _p("reported", "Certificate Transparency (crt.sh)", _when(dims, "surface"),
                  f"openssl s_client -connect {key}:443 -servername {key} </dev/null | openssl x509 -noout -dates",
                  [("crt.sh", f"https://crt.sh/?q={key}")])
    if kind == "host":
        # the host exists (confirmed), but "test" or "admin" is guessed from its name
        return _p("possible", "Certificate Transparency + live DNS (purpose guessed from the name)", _when(dims, "surface"),
                  f"nslookup {key}", [("crt.sh", f"https://crt.sh/?q={key}")])
    if kind == "breach":
        b = next((x for x in ((dims.get("breach") or {}).get("evidence") or {}).get("breaches") or []
                  if x.get("title") == key), {})
        url = f"https://haveibeenpwned.com/Breach/{b['name']}" if b.get("name") else "https://haveibeenpwned.com/PwnedWebsites"
        return _p("reported", "Have I Been Pwned", _when(dims, "breach"), None, [("Have I Been Pwned", url)])
    if kind in ("stolen", "stolen-host"):
        ev = (dims.get("credentials") or {}).get("evidence") or {}
        links = [("Hudson Rock", ev["verify_url"])] if ev.get("verify_url") else []
        return _p("reported", "Hudson Rock (infostealer data)", ev.get("queried_at") or _when(dims, "credentials"),
                  None, links)
    if kind == "posture":
        item = next((i for i in ((dims.get("posture") or {}).get("evidence") or {}).get("checks") or []
                     if i.get("id") == key), {})
        links = [("Public record", item["link"])] if item.get("link") else []
        return _p("confirmed", "GeoThreatLens (public DNS and HTTPS)", _when(dims, "posture"), item.get("command"), links)
    if kind == "abuse":
        a = next((x for x in ((dims.get("abuse") or {}).get("evidence") or {}).get("addresses") or []
                  if x.get("ip") == key), {})
        return _p("reported", "AbuseIPDB (reports by other organisations)", _when(dims, "abuse"), None,
                  [("AbuseIPDB", a.get("link") or f"https://www.abuseipdb.com/check/{key}")])
    if kind == "lookalike":
        d = next((x for x in ((dims.get("lookalike") or {}).get("evidence") or {}).get("found") or []
                  if x.get("domain") == key), {})
        links = [("DNS record", d["link"])] if d.get("link") else []
        links.append(("Registry lookup (owner, date)", d.get("whois") or f"https://lookup.icann.org/en/lookup?name={key}"))
        return _p("confirmed", "GeoThreatLens (public DNS)", _when(dims, "lookalike"), f"nslookup {key}", links)
    return _p("reported", "-", None)


def attach(findings, dims, domain=None):
    for f in findings:
        f["proof"] = for_finding(f, dims, domain)
    return findings


def tally(cards):
    """{"confirmed": n, "reported": n, "possible": n} over all findings of fix cards."""
    out = {k: 0 for k in ORDER}
    for c in cards or []:
        for f in c.get("findings") or []:
            conf = (f.get("proof") or {}).get("confidence")
            if conf in out:
                out[conf] += 1
    return out
