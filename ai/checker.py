"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ai/checker.py: the anti-hallucination checker

Every statement the AI writes must:
  1. cite at least one ID that exists in the evidence pack (E.. or F..)
  2. use only CVE IDs, IP addresses, hostnames and numbers that appear in the
     facts it cites (the vendor's own domain is always allowed; small whole
     numbers up to 10 are allowed for counting and ordering)
Statements that fail are removed and listed as problems, so the AI can be asked
once more. Code decides what is true; the AI only explains it.
"""

import re

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_RE = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b", re.I)
HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
NUM_RE = re.compile(r"\d+(?:\.\d+)?")
CITE_RE = re.compile(r"\b[EF]\d{1,3}\b")
SMALL = 10


def _normalise_numbers(text):
    """'184 000', '184,000' and '184 000' become 184000; '9,8' becomes 9.8."""
    text = re.sub(r"(?<=\d)[ ,  .](?=\d{3}\b)", "", text)
    return re.sub(r"(?<=\d),(?=\d)", ".", text)


def _numbers(text):
    out = set()
    for n in NUM_RE.findall(_normalise_numbers(text)):
        try:
            out.add(float(n))
        except ValueError:
            pass
    return out


def tokens(text):
    """Checkable facts inside a piece of text."""
    clean = CITE_RE.sub(" ", text)
    ips = set(IPV4_RE.findall(clean)) | {x.lower() for x in IPV6_RE.findall(clean) if x.count(":") >= 2}
    no_ips = IPV4_RE.sub(" ", clean)
    return {
        "cves": {c.upper() for c in CVE_RE.findall(clean)},
        "ips": ips,
        "hosts": {h.lower().rstrip(".") for h in HOST_RE.findall(no_ips)},
        "numbers": _numbers(CVE_RE.sub(" ", IPV6_RE.sub(" ", no_ips))),
    }


def check_statement(text, cites, pack_index, domain):
    """Return a list of problems; empty means the statement is grounded."""
    problems = []
    cites = [c for c in (cites or []) if isinstance(c, str)]
    if not cites:
        return ["no evidence cited"]
    unknown = [c for c in cites if c not in pack_index]
    if unknown:
        problems.append("cites unknown evidence " + ", ".join(unknown))
    source = " ".join(pack_index[c]["text"] for c in cites if c in pack_index)
    have, said = tokens(source), tokens(text)
    for cve in said["cves"] - have["cves"]:
        problems.append(f"{cve} is not in the cited evidence")
    for ip in said["ips"] - have["ips"]:
        problems.append(f"address {ip} is not in the cited evidence")
    domain = (domain or "").lower()
    for host in said["hosts"] - have["hosts"]:
        if host != domain:
            problems.append(f"host {host} is not in the cited evidence")
    for n in said["numbers"] - have["numbers"]:
        if not (n.is_integer() and 0 <= n <= SMALL):
            problems.append(f"number {n:g} is not in the cited evidence")
    return problems


def check_report(report, pack_index, domain, sections):
    """Keep grounded statements; return (clean, problems, stats)."""
    clean, problems, total, kept = {}, [], 0, 0
    for sec in sections:
        items = report.get(sec) if isinstance(report, dict) else None
        good = []
        if not isinstance(items, list):
            problems.append(f"{sec}: missing or not a list")
            items = []
        for i, item in enumerate(items, 1):
            if not isinstance(item, dict) or not isinstance(item.get("text"), str) or not item["text"].strip():
                problems.append(f"{sec} item {i}: not in the required format")
                continue
            total += 1
            issues = check_statement(item["text"], item.get("cites"), pack_index, domain)
            if issues:
                problems.append(f"{sec} item {i} removed: " + "; ".join(issues))
            else:
                kept += 1
                kept_item = {"text": item["text"].strip(), "cites": [c for c in item["cites"] if c in pack_index]}
                if isinstance(item.get("fix"), str) and item["fix"] in pack_index:
                    kept_item["fix"] = item["fix"]
                good.append(kept_item)
        clean[sec] = good
    return clean, problems, {"statements": total, "verified": kept, "removed": total - kept}
