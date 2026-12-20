"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

cve_match.py: does a CVE really apply to the software seen on the vendor's server?

Shodan suggests CVEs from version banners. Banners are coarse ("Apache httpd"),
so the list often includes CVEs for add-on modules or other products that only
run on top of Apache, and old CVEs for versions long since replaced. Reporting
those would make the whole report easy to dismiss.

Every CVE is checked against NVD's own list of affected products and versions
(its "configurations"), compared with the exact products and versions Shodan saw:

  match     the product was seen and its version is in the affected range
  possible  the product was seen but its version is unknown, or NVD has not
            yet listed affected products (cannot be ruled out)
  unlikely  the CVE affects products not seen on the server (for example an
            add-on module, or another application), or only versions the
            server is not running

"unlikely" CVEs stay visible with the reason, but do not raise the score and do
not become fixes. Even a "match" stays a *potential* vulnerability: vendors often
patch without changing the version banner, so it is labelled "possible", never
"confirmed".
"""

import re

# Linux distributions appear in NVD as "the system that shipped the vulnerable
# package". Running that distribution does not mean the vulnerable package is
# installed, so these entries never decide that a CVE applies.
DISTRO_VENDORS = {"debian", "canonical", "opensuse", "suse", "novell", "fedoraproject", "redhat", "centos",
                  "oracle", "amazon", "almalinux", "rocky", "gentoo", "archlinux", "mageia", "slackware"}

# Same product published under different vendor names over the years
VENDOR_ALIASES = [{"nginx", "f5", "igor_sysoev"}, {"openbsd", "openssh"}, {"isc", "internet_systems_consortium"},
                  {"microsoft", "microsoft_corporation"}]


def _same_vendor(a, b):
    return a == b or any(a in g and b in g for g in VENDOR_ALIASES)


def parse_cpe(cpe):
    """'cpe:/a:apache:http_server:2.4.72' or 'cpe:2.3:a:apache:http_server:2.4.72:*:...'
    -> (vendor, product, version or None)."""
    if not cpe:
        return None
    parts = cpe.split(":")
    if cpe.startswith("cpe:2.3:"):
        parts = parts[2:]                    # a, vendor, product, version, ...
    elif cpe.startswith("cpe:/"):
        parts = [parts[1].lstrip("/")] + parts[2:]
    else:
        return None
    if len(parts) < 3:
        return None
    version = parts[3] if len(parts) > 3 and parts[3] not in ("", "*", "-") else None
    return parts[1].lower(), parts[2].lower(), version


def vkey(v):
    """'2.4.72' -> (2, 4, 72); '7.9p1' -> (7, 9, 'p', 1). Numbers sort before letters."""
    out = []
    for tok in re.findall(r"\d+|[a-z]+", str(v).lower()):
        out.append((0, int(tok)) if tok.isdigit() else (1, tok))
    return tuple(out)


def in_range(version, m):
    """Is a seen version inside one NVD cpeMatch entry?"""
    exact = m.get("version")
    if exact:
        return vkey(version) == vkey(exact)
    v = vkey(version)
    if m.get("start_incl") and v < vkey(m["start_incl"]):
        return False
    if m.get("start_excl") and v <= vkey(m["start_excl"]):
        return False
    if m.get("end_incl") and v > vkey(m["end_incl"]):
        return False
    if m.get("end_excl") and v >= vkey(m["end_excl"]):
        return False
    return True


def _is_distro(criteria, vendor):
    return (criteria or "").startswith(("cpe:2.3:o:", "cpe:/o:")) and vendor in DISTRO_VENDORS


def _entry(m):
    p = parse_cpe(m.get("criteria"))
    if not p or _is_distro(m.get("criteria"), p[0]):
        return None
    e = {"vendor": p[0], "product": p[1], "version": p[2], "vulnerable": bool(m.get("vulnerable")),
         "start_incl": m.get("versionStartIncluding"), "start_excl": m.get("versionStartExcluding"),
         "end_incl": m.get("versionEndIncluding"), "end_excl": m.get("versionEndExcluding")}
    return {k: v for k, v in e.items() if v is not None and v != ""} | {"vulnerable": e["vulnerable"]}


def affects_from_nvd(cve):
    """NVD configurations in compact form: [{"op": "AND"|"OR", "nodes": [[entry, ...], ...]}].

    A configuration with operator AND (for example "phpMyAdmin running on Apache")
    applies only when every node is present; entries with vulnerable=false are the
    platform it runs on, not the vulnerable product.
    """
    out = []
    for conf in cve.get("configurations") or []:
        nodes = []
        for node in conf.get("nodes") or []:
            if node.get("negate"):
                continue
            entries = [e for e in (_entry(m) for m in node.get("cpeMatch") or []) if e]
            if entries:
                nodes.append(entries[:30])
        if nodes:
            out.append({"op": (conf.get("operator") or "OR").upper(), "nodes": nodes[:6]})
    return out[:12]


def _name(e):
    """'apache', 'mod_fcgid' -> 'Apache mod fcgid'; vendor shown once when it repeats the product."""
    vendor, product = e["vendor"].replace("_", " "), e["product"].replace("_", " ")
    if vendor == product or product.startswith(vendor) or vendor.startswith(product):
        return product                     # e.g. vendor "ragnarok online control panel project"
    return f"{vendor} {product}"


def _range_text(m):
    if m.get("version"):
        return m["version"]
    lo = m.get("start_incl") and f"from {m['start_incl']}" or m.get("start_excl") and f"after {m['start_excl']}" or ""
    hi = m.get("end_incl") and f"up to {m['end_incl']}" or m.get("end_excl") and f"before {m['end_excl']}" or ""
    return " ".join(x for x in (lo, hi) if x) or "all versions"


def _node_state(entries, seen, vulnerable_only):
    """match | noversion | version_out | absent, with the entry that decided it."""
    best, best_e, versions = "absent", None, []
    rank = {"absent": 0, "version_out": 1, "noversion": 2, "match": 3}
    for m in entries:
        if vulnerable_only and not m.get("vulnerable"):
            continue
        for vendor, product, version in seen:
            if product != m["product"] or not _same_vendor(vendor, m["vendor"]):
                continue
            if version is None:
                state = "noversion"
            elif in_range(version, m):
                state = "match"
            else:
                state = "version_out"
                versions.append(version)
            if rank[state] > rank[best]:
                best, best_e = state, (m, version)
    return best, best_e, versions


def assess(affects, seen_cpes):
    """-> {"status": match|possible|unlikely, "reason": plain English}."""
    seen = [p for p in (parse_cpe(c) for c in seen_cpes or []) if p]
    if affects is None:
        return {"status": "possible", "reason": "affected products not checked (older cached record)"}
    if not affects:
        return {"status": "possible", "reason": "NVD has not yet listed the affected products"}
    found_match = found_noversion = None
    version_out, products = [], []
    for conf in affects:
        if conf["op"] == "AND":
            states = [_node_state(n, seen, vulnerable_only=False) for n in conf["nodes"]]
            vuln_nodes = [st for n, st in zip(conf["nodes"], states) if any(e.get("vulnerable") for e in n)]
            if all(st[0] in ("match", "noversion") for st in states) and vuln_nodes:
                decided = vuln_nodes[0]
                if all(st[0] == "match" for st in states):
                    found_match = found_match or decided[1]
                else:
                    found_noversion = found_noversion or decided[1]
            else:
                for st in states:
                    if st[0] == "version_out":
                        version_out.append((st[1][0], st[2]))
        else:
            for n in conf["nodes"]:
                st = _node_state(n, seen, vulnerable_only=True)
                if st[0] == "match":
                    found_match = found_match or st[1]
                elif st[0] == "noversion":
                    found_noversion = found_noversion or st[1]
                elif st[0] == "version_out":
                    version_out.append((st[1][0], st[2]))
        for n in conf["nodes"]:
            products += [_name(e) for e in n if e.get("vulnerable")]
    if found_match:
        m, version = found_match
        return {"status": "match", "reason": f"{_name(m)} {version} seen, affected versions: {_range_text(m)}"}
    if found_noversion:
        m, _v = found_noversion
        return {"status": "possible", "reason": f"{_name(m)} seen, but its version is not visible from outside"}
    if version_out:
        m, versions = version_out[0]
        return {"status": "unlikely",
                "reason": f"{_name(m)} {', '.join(sorted(set(versions))[:3])} seen; affected versions: {_range_text(m)}"}
    products = sorted(set(products))
    return {"status": "unlikely",
            "reason": f"affects {', '.join(products[:3])}{' and others' if len(products) > 3 else ''}, "
                      f"which was not seen on the server"}


def counts(cve):
    """True when a CVE may raise the score and become a fix."""
    return (cve.get("match") or {}).get("status") != "unlikely"
