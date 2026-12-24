"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ai/evidence.py: the evidence pack, the only thing the AI is allowed to see

Every fact from the latest scan gets an ID:
  E1, E2 ...  facts (vendor, scores, findings, breaches, logins, approval)
  F1, F2 ...  built-in fixes from fixes.py (the only allowed remediation advice)

Facts are plain English sentences built by code from saved evidence. The AI
must cite these IDs, and the checker (ai/checker.py) compares every CVE, IP,
hostname and number it writes against the facts it cited.
"""


import checks
import compliance
import fixes
import proof

DIMENSION_NAMES = {"cves": "Vulnerabilities (CVEs)", "ports": "Exposed services (ports)", "tls": "TLS and certificates",
                   "breach": "Data breaches", "credentials": "Stolen logins (infostealers)",
                   "posture": "Email and web security (SPF, DMARC, HSTS, headers, DNSSEC, security.txt)"}


def _fmt(text, params):
    try:
        return text % (params or {})
    except (KeyError, TypeError, ValueError):
        return text


def build(v, dims, fix_cards, approval_state=None, login_check=None):
    """Return {"facts": [{id, text, group}], "fixes": [{id, text, key}], "domain": ...}."""
    facts, fixes_out = [], []

    def add(group, text, fix=None):
        fid = f"E{len(facts) + 1}"
        facts.append({"id": fid, "group": group, "text": text, "fix": fix})
        return fid

    jewels = ", ".join(v.get("crown_jewels") or []) or "none declared"
    add("vendor", f"Vendor domain {v['domain']}, sector {v.get('sector')}, data at stake: {jewels}. "
                  f"Last scan on {v.get('last_scan')}.")
    add("score", f"Overall business risk score {v.get('overall')} out of 100 (level {v.get('level')}). "
                 f"Technical score {v.get('base_score')} multiplied by {v.get('multiplier')} for sector and data at stake.")
    for key, name in DIMENSION_NAMES.items():
        d = (v.get("dimensions") or {}).get(key) or {}
        if d.get("score") is None:
            add("dimension", f"{name}: not measured in this scan (source unavailable).")
        else:
            add("dimension", f"{name}: score {d.get('score')} out of 100. {d.get('finding') or ''}".strip())
    for d in v.get("drivers") or []:
        add("driver", f"Score raised to at least {d.get('floor')} because: {_fmt(d.get('reason', ''), d.get('params'))}.")

    d = dims or {}
    ev = lambda k: (d.get(k) or {}).get("evidence") or {}

    for c in checks.run(d):
        if c["status"] == "not_checked":
            continue
        add("check", f"Check ({c['status'].replace('_', ' ')}): " + _fmt(c["text"], c["params"]))

    # Email, website and DNS security settings, observed directly
    post = ev("posture")
    for c in post.get("checks") or []:
        if c.get("status") == "issue":
            how = f" Anyone can check with: {c['command']}." if c.get("command") else ""
            add("finding", f"{c['observed']} (domain {v['domain']}, observed {post.get('checked_at')}).{how}",
                fixes.POSTURE_FIX.get(c["id"]))

    # Abuse reports against the vendor's addresses (AbuseIPDB)
    ab = ev("abuse")
    for a in [x for x in ab.get("addresses") or [] if x.get("reports")][:10]:
        caveat = (" The address belongs to a hosting provider and does not carry the vendor's name, so the reports may "
                  "concern another customer of that provider.") if a.get("shared") else ""
        add("finding", f"Address {a['ip']} was reported for abuse by {a['reporters']} organisations ({a['reports']} reports "
                       f"in {ab.get('days')} days, last {a.get('last_reported')}), AbuseIPDB confidence {a['score']}%, "
                       f"provider {a.get('isp')}.{caveat}",
            "abuse_reports" if (a.get("severity") in ("high", "medium") or a["score"] >= 25) else None)

    # Look-alike domains registered by others
    look = ev("lookalike")
    for f in [x for x in look.get("found") or [] if not x.get("vendor_owned")][:15]:
        mail = f" It has mail servers ({', '.join(f['mx'][:2])}), so it can send and receive email." if f.get("mx") else ""
        when = f" Registered on {f['registered']}." if f.get("registered") else " Registration date unknown."
        old = " Registered over two years ago, so it probably belongs to an unrelated organisation." \
            if f.get("age") == "old" else ""
        add("finding", f"Look-alike domain {f['domain']} ({f['how']}) exists"
                       f"{' and resolves to ' + ', '.join(f['ips'][:2]) if f.get('ips') else ''}.{mail}{when}{old} "
                       f"Owner unknown; observed {look.get('checked_at')}.",
            "lookalike_domains" if f.get("age") != "old" else None)

    # How strong the evidence is
    t = proof.tally(fix_cards)
    if any(t.values()):
        add("confidence", f"Evidence strength of the findings: {t['confirmed']} confirmed (observed directly), "
                          f"{t['reported']} reported by trusted third-party sources, "
                          f"{t['possible']} possible (inferred from software versions, may already be patched).")

    # Exposed services: host, address, port, service, why it is risky, software seen
    for h in [x for x in ev("ports").get("hosts") or [] if x.get("shared")][:10]:
        add("host", f"Address {h.get('ip')} ({', '.join(h.get('names') or [])}) is a shared hosting platform that also "
                    f"serves {', '.join((h.get('hostnames') or [])[:3])}. Its open ports and software belong to the "
                    f"hosting provider and are not counted against the vendor.")
    for h in [x for x in ev("ports").get("hosts") or [] if not x.get("shared")][:25]:
        where = ", ".join(h.get("names") or []) or h.get("ip")
        for r in h.get("risky") or []:
            add("finding", f"Port {r['port']} ({r.get('service')}) is open to the internet on {where} "
                           f"(address {h.get('ip')}). Why it is risky: {r.get('why') or 'exposed service'}.",
                fixes.port_fix(r["port"]))
        others = [p for p in h.get("ports") or [] if p not in {r["port"] for r in h.get("risky") or []}]
        if others or h.get("cpes"):
            sw = ", ".join(h.get("cpes") or []) or "not identified"
            add("host", f"Host {where} (address {h.get('ip')}) also has ports {', '.join(map(str, others)) or 'none'} open. "
                        f"Software identified: {sw}.")

    # Vulnerabilities: ID, CVSS, publication, description, CISA exploitation data
    all_cves = ev("cves").get("cves") or []
    for c in [x for x in all_cves if (x.get("match") or {}).get("status") != "unlikely"][:20]:
        kev = (f" It is on the CISA list of actively exploited vulnerabilities since {c.get('kev_added')}; "
               f"CISA required action: {c.get('kev_action') or 'apply updates'}.") if c.get("kev") else ""
        m = c.get("match") or {}
        fit = (f" Applicability: {m.get('reason')}. Still a potential vulnerability: vendors often patch without "
               f"changing the version banner.") if m else ""
        add("finding", f"{c.get('id')}: CVSS {c.get('cvss')} ({c.get('severity') or 'unknown'} severity), "
                       f"published {c.get('published')}. Description: {(c.get('description') or 'not available')[:300]}{kev}{fit}",
            "cve_exploited" if c.get("kev") else "cve_patch" if (c.get("cvss") or 0) >= 7 else None)
    aside = [x for x in all_cves if (x.get("match") or {}).get("status") == "unlikely"]
    if aside:
        add("cves", f"{len(aside)} CVEs suggested from version banners were set aside as unlikely matches, because NVD "
                    f"lists them for other products or versions than those seen ({', '.join(x['id'] for x in aside[:8])}). "
                    f"They are not counted in the score and must not be presented as vulnerabilities of the vendor.")

    # TLS and certificates per address
    for e in (ev("tls").get("endpoints") or [])[:10]:
        cert = e.get("certificate") or {}
        weak = ", ".join(e.get("weak_protocols") or []) or "none"
        text = (f"TLS on {e.get('ip')} ({e.get('ip_version') or ''}): grade {e.get('grade')}, weak protocols: {weak}.")
        if cert:
            trust = "trusted" if cert.get("trusted") else ("NOT trusted (" + "; ".join(cert.get("trust_errors") or cert.get("issues") or ["unknown reason"]) + ")")
            text += (f" Certificate for {cert.get('subject')} issued by {cert.get('issuer')}, "
                     f"expires {cert.get('expires')}, {trust}.")
        fx = "cert_untrusted" if cert and not cert.get("trusted") else "tls_config" if e.get("weak_protocols") else None
        add("finding", text, fx)

    # Certificates actually presented by each host (live HTTPS check)
    crow = ev("certs").get("hosts") or []
    status_text = {"expired": "EXPIRED", "name_mismatch": "issued for a different name", "untrusted": "NOT trusted",
                   "chain_incomplete": "sent WITHOUT its intermediate certificate (incomplete chain; most browsers "
                                       "repair this, apps and older systems fail)",
                   "expiring": "expiring within 14 days"}
    for r in crow:
        c = r.get("cert") or {}
        if r["status"] in status_text:
            why = f" Reason: {r['error']}." if r.get("error") else ""
            add("finding", f"Certificate on {r['host']} (address {r.get('ip')}) is {status_text[r['status']]}: "
                           f"issued for {c.get('subject')} (names: {', '.join(c.get('names') or []) or 'none'}), "
                           f"issuer {c.get('issuer')}, serial {c.get('serial')}, SHA-256 {c.get('sha256')}, "
                           f"valid {c.get('valid_from')} to {c.get('valid_to')}.{why}",
                "cert_expired" if r["status"] in ("expired", "expiring") else
                "cert_chain" if r["status"] == "chain_incomplete" else "cert_untrusted")
    if crow:
        valid = [r["host"] for r in crow if r["status"] == "valid"]
        none = [r["host"] for r in crow if r["status"] == "no_https"]
        private = [r["host"] for r in crow if r["status"] == "not_public"]
        add("certs", f"Certificates checked live on {len(crow)} hosts. Valid on {len(valid)}: "
                     f"{', '.join(valid[:30]) or 'none'}. No HTTPS answer from {len(none)}: {', '.join(none[:20]) or 'none'}."
                     + (f" Not contacted because the name points to a private address: {', '.join(private[:20])}."
                        if private else ""))

    # Attack surface: non-public looking and expired-certificate subdomains
    surf = ev("surface")
    hosts = surf.get("hosts") or []
    if hosts:
        add("surface", f"{len(hosts)} live subdomains found in public certificate logs.")
    for h in [h for h in hosts if h.get("sensitive")][:15]:
        add("finding", f"Subdomain {h['host']} looks non-public (name contains: {', '.join(h['sensitive'])}) "
                       f"and is reachable from the internet at {', '.join(h.get('ips') or [])}.", "internal_host")
    for h in [h for h in hosts if h.get("cert_expired") and not crow][:10]:
        add("finding", f"Subdomain {h['host']} is live but its certificate expired on {h.get('cert_expiry')}.", "cert_expired")

    breach = ev("breach")
    for b in breach.get("breaches") or []:
        classes = ", ".join(b.get("data_classes") or []) or "not listed"
        from collectors.hibp import age_band
        band = b.get("band") or age_band(b.get("date"))[0]
        counted = "older than 5 years, history only" if band == "history" else "counted in the score"
        add("breach", f"Breach '{b.get('title')}' happened on {b.get('date') or 'an unknown date'}, "
                      f"{b.get('accounts') or 'unknown number of'} accounts, data exposed: {classes}; {counted}.", "breach")

    creds = ev("credentials")
    if "employees" in creds:
        add("logins", f"{creds.get('employees', 0)} staff logins and {creds.get('users', 0)} customer logins for this "
                      "domain were stolen by infostealer malware from infected computers and circulate on criminal "
                      "markets. This is not a weakness in how the vendor stores passwords. The source gives no dates. "
                      "Names of the people affected are not provided by the source and are never collected.",
            "stolen_staff" if creds.get("employees") else "stolen_users" if creds.get("users") else None)
        if creds.get("queried_at"):
            add("logins", f"Source: Hudson Rock, queried {creds['queried_at']}; answer fingerprint SHA-256 "
                          f"{creds.get('snapshot_sha256')}; anyone can re-check at {creds.get('verify_url')}. "
                          "This is an exposure indicator (infected staff computers), not proof that the vendor's systems were breached.")
        staff = creds.get("employee_login_hosts") or []
        if staff:
            add("logins", "Stolen staff logins were used on: " +
                ", ".join(f"{x['host']} ({x['count']})" for x in staff[:10]) + ".", "stolen_staff")
        users = creds.get("user_login_hosts") or []
        if users:
            add("logins", "Stolen customer logins were used on: " +
                ", ".join(f"{x['host']} ({x['count']})" for x in users[:10]) + ".", "stolen_users")

    if login_check:
        for r in login_check.get("results") or []:
            if r.get("status") == "found":
                inf = "; ".join(", ".join(f"{k.replace('_', ' ')} {v}" for k, v in i.items()) for i in r.get("infections") or [])
                add("logins", f"Account check on {login_check.get('checked_at')}: {r['email']} appears in infostealer data. "
                              f"{inf or 'No further details given by the source.'}", "stolen_staff")
        clean = [r["email"] for r in login_check.get("results") or [] if r.get("status") == "not_found"]
        if clean:
            add("logins", f"Account check on {login_check.get('checked_at')}: not found in infostealer data: {', '.join(clean)}.")

    a = (approval_state or {}).get("approval")
    if a:
        add("approval", f"Recorded decision: {a.get('decision')} for {a.get('data_class')} data, "
                        f"{a.get('environment')} environment, {a.get('access')} access, by {a.get('decided_by')}. "
                        f"Reason given: {a.get('rationale')}")
        for c in (approval_state or {}).get("conditions") or []:
            due = f", due {c['due_date']}" if c.get("due_date") else ""
            add("condition", f"Approval condition '{c.get('text')}'{due}, status {c.get('state') or c.get('status')}.")

    for i, c in enumerate(fix_cards or [], 1):
        covered = "; ".join(f["label"] for f in c["findings"][:6])
        steps = " ".join(c["steps"])
        fixes_out.append({"id": f"F{i}", "key": c["key"],
                          "text": f"{c['title']}. Why: {c['why']} What could happen: {c['impact']} "
                                  f"Attack techniques (MITRE ATT&CK): {', '.join(t + ' ' + n for t, n in c['attack'])}. "
                                  f"Steps: {steps} Effort: {c['effort']}. "
                                  f"Owner: {c['owner']}. Verify: {c['verify']}. "
                                  f"Evidence relevant to (not a compliance verdict): {compliance.as_text(c['key'])}. "
                                  f"Covers: {covered}."})

    return {"domain": v["domain"], "facts": facts, "fixes": fixes_out}


def as_text(pack):
    lines = ["EVIDENCE"] + [f"{f['id']}: {f['text']}" for f in pack["facts"]]
    lines += ["", "FIXES (the only remediation advice you may give)"] + [f"{f['id']}: {f['text']}" for f in pack["fixes"]]
    return "\n".join(lines)


def by_id(pack):
    return {x["id"]: x for x in pack["facts"] + pack["fixes"]}
