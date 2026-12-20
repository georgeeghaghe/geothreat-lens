"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

changes.py: "What changed" between two assessments of the same vendor

Every scan's evidence is turned into a flat set of findings, each with a stable
fingerprint (for example "port|203.0.113.20|3389" or "cve|CVE-2024-1234"), so the
same finding can be recognised in the next scan. Comparing two sets gives:

  appeared             in the newer scan only
  changed              in both, but its value moved (a TLS grade, a count)
  no longer observed   in the older scan only

A finding is only called "no longer observed" when its source actually ran in
both scans. If a source failed in one of them, its findings are left out of the
comparison instead of being reported as fixed.
"""

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _f(kind, key, label, value=None, severity="info", host=None):
    return {"fp": f"{kind}|{key}", "kind": kind, "label": label, "value": value,
            "severity": severity, "host": host}


def _where(h):
    names = h.get("names") or []
    return f"{names[0]} ({h['ip']})" if names else h["ip"]


def extract(dims):
    """dims: {dimension: {"score", "evidence", "error"}} for one scan -> {fp: finding}."""
    out = {}

    def add(f):
        out[f["fp"]] = f

    ports = (dims.get("ports") or {}).get("evidence") or {}
    for h in ports.get("hosts") or []:
        risky = {r["port"]: r for r in h.get("risky") or []}
        for p in h.get("ports") or []:
            r = risky.get(p)
            sev = "high" if r and r["points"] >= 20 else "low" if r else "info"
            name = f"{r['service']} ({p})" if r else f"Port {p}"
            note = ""
            if h.get("shared"):
                sev = "info"                       # the hosting provider's port, not the vendor's
                note = " (shared hosting platform: this port belongs to the provider)"
            add(_f("port", f"{h['ip']}|{p}", f"{name} open on {_where(h)}{note}", severity=sev,
                   host=(h.get("names") or [h["ip"]])[0]))

    cves = (dims.get("cves") or {}).get("evidence") or {}
    for c in cves.get("cves") or []:
        cvss = c.get("cvss")
        match = c.get("match") or {}
        sev = "high" if c.get("kev") or (cvss or 0) >= 9 else "medium" if (cvss or 0) >= 7 else "low"
        label = f"{c['id']}" + (f" (CVSS {cvss})" if cvss is not None else "") + (" actively exploited" if c.get("kev") else "")
        if match.get("status") == "unlikely":
            sev = "info"                                   # set aside: not counted, no fix
            label += f" - unlikely match: {match.get('reason')}"
        elif match.get("status") == "match":
            label += f" - {match.get('reason')}"
        add(_f("cve", c["id"], label, value="kev" if c.get("kev") else None, severity=sev))

    tls = (dims.get("tls") or {}).get("evidence") or {}
    for e in tls.get("endpoints") or []:
        grade = e.get("grade")
        sev = "high" if grade in ("T", "M", "F") else "medium" if grade in ("C", "D", "E") else "low" if grade == "B" else "info"
        add(_f("tls", e.get("ip"), f"TLS grade on {e.get('ip')}", value=grade, severity=sev, host=e.get("ip")))
        cert = e.get("certificate") or {}
        if cert and cert.get("trusted") is False:
            add(_f("cert-untrusted", e.get("ip"), f"Untrusted certificate on {e.get('ip')} ({cert.get('subject') or 'unknown'})",
                   severity="high", host=e.get("ip")))

    breach = (dims.get("breach") or {}).get("evidence") or {}
    for b in breach.get("breaches") or []:
        add(_f("breach", b.get("title"), f"Breach: {b.get('title')} ({b.get('date')})", severity="medium"))

    creds = (dims.get("credentials") or {}).get("evidence") or {}
    if "employees" in creds:
        sev = "high" if creds.get("employees") else "info"
        add(_f("stolen", "employees", "Employee logins stolen by infostealers", value=creds.get("employees"), severity=sev))
        add(_f("stolen", "users", "User logins stolen by infostealers", value=creds.get("users"),
               severity="medium" if creds.get("users") else "info"))
    for key in ("employee_login_hosts", "user_login_hosts"):
        who = "staff" if key.startswith("employee") else "user"
        for item in creds.get(key) or []:
            add(_f("stolen-host", f"{who}|{item['host']}", f"Stolen {who} logins used on {item['host']}",
                   value=item.get("count"), severity="medium", host=item["host"]))

    certs = (dims.get("certs") or {}).get("evidence") or {}
    names = {"expired": "expired", "name_mismatch": "issued for a different name", "untrusted": "not trusted",
             "chain_incomplete": "sent without its intermediate certificate (incomplete chain)",
             "expiring": "expires soon"}
    for r in certs.get("hosts") or []:
        if r.get("status") in names:
            c = r.get("cert") or {}
            sev = "medium" if r["status"] in ("expiring", "chain_incomplete") else "high"
            add(_f("cert-host", r["host"], f"Certificate on {r['host']} {names[r['status']]} "
                                           f"(serial {c.get('serial')}, valid to {c.get('valid_to')})",
                   value=r["status"], severity=sev, host=r["host"]))

    posture = (dims.get("posture") or {}).get("evidence") or {}
    for c in posture.get("checks") or []:
        if c.get("status") == "issue":
            add(_f("posture", c["id"], c["observed"], value=c["observed"], severity=c.get("severity") or "low"))

    abuse = (dims.get("abuse") or {}).get("evidence") or {}
    for a in abuse.get("addresses") or []:
        if a.get("reports"):
            note = " (shared hosting address: may concern another customer)" if a.get("shared") else ""
            add(_f("abuse", a["ip"], f"{a['ip']} reported for abuse: confidence {a['score']}%, {a['reports']} reports "
                                     f"by {a['reporters']} organisations, last {a.get('last_reported')}{note}",
                   value=a["score"], severity=a.get("severity") or "low", host=a["ip"]))

    look = (dims.get("lookalike") or {}).get("evidence") or {}
    for d in look.get("found") or []:
        if d.get("vendor_owned"):
            continue
        age = d.get("age") or "unknown"
        when = f"registered {d['registered']}" if d.get("registered") else "registration date unknown"
        mail = ", can send and receive email" if d.get("mx") else ""
        note = ", probably an unrelated organisation" if age == "old" else ""
        sev = ("info" if age == "old" else
               "high" if age == "recent" and d.get("mx") else
               "medium" if age == "recent" or d.get("mx") else "low")
        add(_f("lookalike", d["domain"],
               f"Look-alike domain {d['domain']} exists ({d['how']}; owner unknown, {when}{mail}{note})",
               value=d.get("registered"), severity=sev))

    surface = (dims.get("surface") or {}).get("evidence") or {}
    for h in surface.get("hosts") or []:
        sev = "medium" if h.get("sensitive") else "info"
        tag = f" [{', '.join(h['sensitive'])}]" if h.get("sensitive") else ""
        add(_f("host", h["host"], f"Live host {h['host']}{tag}", severity=sev, host=h["host"]))
        if h.get("cert_expired") and not certs.get("hosts"):   # the live check is more exact when present
            add(_f("cert-expired", h["host"], f"Expired certificate on {h['host']}", severity="medium", host=h["host"]))
    return out


# Which dimension produced each kind, to know whether its source ran in both scans
KIND_SOURCE = {"port": "ports", "cve": "cves", "tls": "tls", "cert-untrusted": "tls", "breach": "breach",
               "stolen": "credentials", "stolen-host": "credentials", "host": "surface", "cert-expired": "surface", "cert-host": "certs",
               "posture": "posture", "lookalike": "lookalike",
               "abuse": "abuse"}


def ran(dims):
    """Dimensions whose source produced a result (not an error) in this scan."""
    ok = set()
    for key, d in dims.items():
        if not d or d.get("error"):
            continue
        if d.get("score") is not None or key in ("surface", "certs", "posture", "lookalike", "abuse"):
            ok.add(key)
    return ok


# Which list of the newer scan must contain a finding's host or address
TARGET_OF = {"host": "surface", "cert-expired": "surface", "cert-host": "certs", "port": "ports",
             "abuse": "abuse", "tls": "tls", "cert-untrusted": "tls"}


def _target(f):
    key = f["fp"].split("|", 1)[1]
    if f["kind"] == "port":
        return key.rsplit("|", 1)[0]          # port|ip|port -> ip
    return key


def _ct_source(dims):
    return ((((dims or {}).get("surface") or {}).get("evidence") or {}).get("ct_source")) or "crt.sh"


def looked_at(dims):
    """Hosts and addresses each host-based source actually looked at in this scan."""
    ev = lambda k: ((dims or {}).get(k) or {}).get("evidence") or {}
    return {
        "surface": {h.get("host") for h in ev("surface").get("hosts") or []},
        "certs": {r.get("host") for r in ev("certs").get("hosts") or []},
        "ports": {h.get("ip") for h in ev("ports").get("hosts") or []},
        "abuse": {a.get("ip") for a in ev("abuse").get("addresses") or []},
        "tls": {e.get("ip") for e in ev("tls").get("endpoints") or []},
    }


def _posture_ids(dims):
    """Posture checks that gave an answer (ok or issue) in this scan."""
    items = (((dims or {}).get("posture") or {}).get("evidence") or {}).get("checks") or []
    return {i["id"] for i in items if i.get("status") in ("ok", "issue")}


def diff(old_dims, new_dims):
    old, new = extract(old_dims), extract(new_dims)
    both = ran(old_dims) & ran(new_dims)
    # Email, website and DNS checks run in groups that can fail on their own, so each
    # check must have answered in both scans to count as appeared or no longer observed
    checked = _posture_ids(old_dims) & _posture_ids(new_dims)

    def comparable(f):
        if f["kind"] == "posture":
            return "posture" in both and f["fp"].split("|", 1)[1] in checked
        return KIND_SOURCE.get(f["kind"]) in both

    # A host or address that was not looked at in the newer scan (for example because
    # the certificate logs were busy and listed fewer subdomains) is "not checked",
    # never "no longer observed".
    seen = looked_at(new_dims)
    # Same subdomain list source in both scans: a host missing now has really gone
    # (removed from DNS). Different source (backup list used): it may just not be listed.
    same_discovery = "surface" in both and _ct_source(old_dims) == _ct_source(new_dims)

    def still_looked_at(f):
        target = TARGET_OF.get(f["kind"])
        return target is None or _target(f) in seen[target] or same_discovery

    appeared = [f for fp, f in new.items() if fp not in old and comparable(f)]
    gone = [f for fp, f in old.items() if fp not in new and comparable(f) and still_looked_at(f)]
    not_checked = [f for fp, f in old.items() if fp not in new and comparable(f) and not still_looked_at(f)]
    changed = []
    for fp, f in new.items():
        if fp in old and old[fp]["value"] != f["value"]:
            changed.append({**f, "old_value": old[fp]["value"]})

    order = lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["label"])
    skipped = sorted((ran(old_dims) | ran(new_dims)) - both)
    return {
        "appeared": sorted(appeared, key=order),
        "changed": sorted(changed, key=order),
        "gone": sorted(gone, key=order),
        "not_checked": sorted(not_checked, key=order),
        "skipped_sources": skipped,
        "unchanged": sum(1 for fp in new if fp in old and old[fp]["value"] == new[fp]["value"]),
    }
