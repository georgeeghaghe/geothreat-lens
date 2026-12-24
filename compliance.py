"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

compliance.py: which regulation or standard each finding is evidence relevant to

One fix key (fixes.py) maps to a short list of references. Wording rule: a finding is
"evidence relevant to" a requirement. An external scan never proves that anyone is or is
not compliant, so this module never says "compliant" or "non-compliant".

Frameworks:
  ISO/IEC 27001:2022 Annex A   supplier controls 5.19 to 5.23 plus the technical control concerned
  DORA (EU 2022/2554)          Art. 28 ICT third-party risk (financial entities)
  NIS2 (EU 2022/2555)          Art. 21(2)(d) supply chain security, plus the measure concerned
  GDPR (EU 2016/679)           Art. 28 processors and Art. 32 security of processing,
                               only relevant when the vendor processes personal data for you

Like fixes.py, this table is the only source: the AI may not add references of its own.
"""


def N_(text):
    return text


FRAMEWORKS = {
    "iso27001": "ISO/IEC 27001",
    "dora": "DORA",
    "nis2": "NIS2",
    "gdpr": "GDPR",
}

# Reference -> short topic (translated in the interface)
TOPICS = {
    ("iso27001", "A.5.19"): N_("Supplier relationships"),
    ("iso27001", "A.5.21"): N_("ICT supply chain"),
    ("iso27001", "A.5.22"): N_("Monitoring of supplier services"),
    ("iso27001", "A.5.7"): N_("Threat intelligence"),
    ("iso27001", "A.5.34"): N_("Privacy and protection of personal data"),
    ("iso27001", "A.8.5"): N_("Secure authentication"),
    ("iso27001", "A.8.8"): N_("Technical vulnerabilities"),
    ("iso27001", "A.8.9"): N_("Configuration management"),
    ("iso27001", "A.8.20"): N_("Network security"),
    ("iso27001", "A.8.21"): N_("Security of network services"),
    ("iso27001", "A.8.24"): N_("Use of cryptography"),
    ("iso27001", "A.8.26"): N_("Application security requirements"),
    ("dora", "Art. 28"): N_("ICT third-party risk"),
    ("nis2", "Art. 21(2)(d)"): N_("Supply chain security"),
    ("nis2", "Art. 21(2)(e)"): N_("Vulnerability handling and disclosure"),
    ("nis2", "Art. 21(2)(h)"): N_("Cryptography and encryption"),
    ("nis2", "Art. 21(2)(j)"): N_("Multi-factor authentication"),
    ("gdpr", "Art. 28"): N_("Processor guarantees"),
    ("gdpr", "Art. 32"): N_("Security of processing"),
}

# Every vendor finding is evidence about the supplier, so these apply to all of them.
BASE = [("iso27001", "A.5.19"), ("iso27001", "A.5.22"), ("dora", "Art. 28"), ("nis2", "Art. 21(2)(d)"),
        ("gdpr", "Art. 28")]

# Fix key -> the specific technical references for that kind of finding.
SPECIFIC = {
    "remote_desktop": [("iso27001", "A.8.20"), ("iso27001", "A.8.5"), ("nis2", "Art. 21(2)(j)"), ("gdpr", "Art. 32")],
    "database": [("iso27001", "A.8.20"), ("gdpr", "Art. 32")],
    "file_sharing": [("iso27001", "A.8.20"), ("gdpr", "Art. 32")],
    "cleartext_service": [("iso27001", "A.8.21"), ("iso27001", "A.8.24"), ("nis2", "Art. 21(2)(h)"), ("gdpr", "Art. 32")],
    "ssh": [("iso27001", "A.8.20"), ("iso27001", "A.8.5")],
    "exposed_service": [("iso27001", "A.8.20"), ("iso27001", "A.8.9")],
    "cve_exploited": [("iso27001", "A.8.8"), ("nis2", "Art. 21(2)(e)"), ("gdpr", "Art. 32")],
    "cve_patch": [("iso27001", "A.8.8"), ("nis2", "Art. 21(2)(e)"), ("gdpr", "Art. 32")],
    "cert_untrusted": [("iso27001", "A.8.24"), ("nis2", "Art. 21(2)(h)"), ("gdpr", "Art. 32")],
    "cert_chain": [("iso27001", "A.8.24"), ("nis2", "Art. 21(2)(h)")],
    "cert_expired": [("iso27001", "A.8.24"), ("nis2", "Art. 21(2)(h)"), ("gdpr", "Art. 32")],
    "tls_config": [("iso27001", "A.8.24"), ("nis2", "Art. 21(2)(h)"), ("gdpr", "Art. 32")],
    "internal_host": [("iso27001", "A.8.9"), ("iso27001", "A.8.20")],
    "stolen_staff": [("iso27001", "A.8.5"), ("iso27001", "A.5.7"), ("nis2", "Art. 21(2)(j)"), ("gdpr", "Art. 32")],
    "stolen_users": [("iso27001", "A.8.5"), ("iso27001", "A.5.34"), ("gdpr", "Art. 32")],
    "breach": [("iso27001", "A.5.34"), ("iso27001", "A.5.7"), ("gdpr", "Art. 32")],
    "ai_service": [("iso27001", "A.8.20"), ("iso27001", "A.8.26"), ("gdpr", "Art. 32")],
    "abuse_reports": [("iso27001", "A.5.7"), ("iso27001", "A.8.20")],
    "lookalike_domains": [("iso27001", "A.5.7")],
    "email_spoofing": [("iso27001", "A.8.21"), ("iso27001", "A.8.9")],
    "hsts": [("iso27001", "A.8.24"), ("iso27001", "A.8.26"), ("nis2", "Art. 21(2)(h)")],
    "web_headers": [("iso27001", "A.8.26"), ("iso27001", "A.8.9")],
    "dnssec": [("iso27001", "A.8.21")],
    "security_txt": [("iso27001", "A.8.8"), ("nis2", "Art. 21(2)(e)")],
}

ORDER = ["iso27001", "dora", "nis2", "gdpr"]

NOTE = N_("Evidence relevant to these requirements. An external scan cannot show that anyone is compliant or not; "
          "GDPR references apply only if the vendor processes personal data for you.")


def refs(key):
    """References for one fix key, grouped by framework in a fixed order.

    Returns [{"framework": "ISO/IEC 27001", "code": "iso27001", "items": [{"ref": "A.8.8", "topic": "..."}]}]
    Unknown keys return [].
    """
    if key not in SPECIFIC:
        return []
    seen, groups = set(), {}
    for fw, ref in SPECIFIC[key] + BASE:
        if (fw, ref) in seen:
            continue
        seen.add((fw, ref))
        groups.setdefault(fw, []).append({"ref": ref, "topic": TOPICS[(fw, ref)]})
    for items in groups.values():
        items.sort(key=_ref_order)
    return [{"code": fw, "framework": FRAMEWORKS[fw], "items": groups[fw]} for fw in ORDER if fw in groups]


def _ref_order(item):
    """A.5.19 before A.8.8 before A.8.20; Art. 21(2)(d) before (e)."""
    parts = []
    for p in item["ref"].replace("Art.", "").replace("A.", "").replace("(", ".").replace(")", "").split("."):
        p = p.strip()
        parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return parts


def as_text(key):
    """One line for the AI evidence pack and the JSON export, e.g.
    'ISO/IEC 27001 A.5.19, A.8.8; DORA Art. 28; NIS2 Art. 21(2)(d), Art. 21(2)(e); GDPR Art. 28, Art. 32'."""
    return "; ".join(g["framework"] + " " + ", ".join(i["ref"] for i in g["items"]) for g in refs(key))


def coverage(cards):
    """For the executive report: which references the current findings touch, with how many fixes each.

    Returns [{"framework": ..., "items": [{"ref", "topic", "fixes": n}]}] in the fixed order.
    """
    counts = {}
    for c in cards or []:
        for g in refs(c["key"]):
            for i in g["items"]:
                counts[(g["code"], i["ref"])] = counts.get((g["code"], i["ref"]), 0) + 1
    out = []
    for fw in ORDER:
        items = [{"ref": ref, "topic": TOPICS[(f, ref)], "fixes": n} for (f, ref), n in counts.items() if f == fw]
        if items:
            items.sort(key=_ref_order)
            out.append({"code": fw, "framework": FRAMEWORKS[fw], "items": items})
    return out
