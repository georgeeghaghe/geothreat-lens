"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

fixes.py: built-in standard fixes, one per finding type (the "Recommend" step)

Works without AI. Every finding from changes.extract() maps to one fix card:
  title    what to do, short enough to become an approval condition
  steps    plain actions for the vendor
  why      the real risk in one line
  effort   quick (hours), days, or project (weeks)
  owner    vendor_it, vendor_dev, or customer (you)
  verify   rescan (GeoThreatLens checks it) or proof (ask the vendor for evidence)

Later, the AI may reword these fixes for an audience, but it may not invent new
ones: this library is the only source of remediation advice (anti-hallucination rule).
"""

import changes


def N_(text):
    return text


FIXES = {
    "remote_desktop": {
        "title": N_("Close or restrict remote desktop"),
        "steps": [N_("Remove remote desktop from direct internet access."),
                  N_("Put it behind a VPN or a zero-trust access gateway with MFA."),
                  N_("Check the logs for unknown logins since it was exposed.")],
        "why": N_("Exposed remote desktop is one of the most common entry points for ransomware."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "database": {
        "title": N_("Take the database off the internet"),
        "steps": [N_("Block the database port at the firewall so only application servers can reach it."),
                  N_("Require strong authentication and turn off default or anonymous accounts."),
                  N_("Check whether data was accessed while it was exposed.")],
        "why": N_("A database reachable from the internet can be read, copied or wiped directly."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "file_sharing": {
        "title": N_("Close file sharing to the internet"),
        "steps": [N_("Block SMB and NetBIOS ports at the internet edge."),
                  N_("Use a secure file transfer service instead if files must be shared.")],
        "why": N_("Internet-facing file sharing has been abused by worms and ransomware for years."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "cleartext_service": {
        "title": N_("Replace unencrypted remote access"),
        "steps": [N_("Turn off Telnet, FTP or VNC on internet-facing hosts."),
                  N_("Use SSH or SFTP with keys, or a VPN, instead.")],
        "why": N_("These services send passwords in clear text or are easy to brute force."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "ssh": {
        "title": N_("Harden or restrict SSH"),
        "steps": [N_("Allow SSH only from known addresses or through a VPN."),
                  N_("Use key-based login and turn off password login."),
                  N_("Keep the SSH server patched.")],
        "why": N_("Open SSH attracts constant password guessing and exploits for old versions."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "exposed_service": {
        "title": N_("Review the exposed service"),
        "steps": [N_("Confirm the service must be reachable from the internet."),
                  N_("If not, block it at the firewall; if yes, patch it and require authentication.")],
        "why": N_("Every unnecessary open service adds attack surface."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "cve_exploited": {
        "title": N_("Patch the actively exploited vulnerability now"),
        "steps": [N_("Apply the vendor patch or the mitigation in the CISA advisory immediately."),
                  N_("If patching is not possible, take the affected service offline or isolate it."),
                  N_("Look for signs of compromise, since attackers are already using this flaw.")],
        "why": N_("This vulnerability is on the CISA list of flaws being exploited in real attacks."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 0},
    "cve_patch": {
        "title": N_("Patch the vulnerable software"),
        "steps": [N_("Upgrade the affected software to a fixed version."),
                  N_("Confirm the version banner changes after patching, or explain a backported fix.")],
        "why": N_("Known vulnerabilities with public details are the first thing attackers try."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 2},
    "cert_untrusted": {
        "title": N_("Install a valid, trusted certificate"),
        "steps": [N_("Issue a certificate from a public authority for the exact hostname."),
                  N_("Install the full certificate chain on every address, IPv4 and IPv6.")],
        "why": N_("Browsers warn users, and people learn to click through warnings, which helps phishing."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "cert_expired": {
        "title": N_("Renew the expired certificate"),
        "steps": [N_("Renew the certificate or remove the host if it is no longer used."),
                  N_("Automate renewal, for example with ACME, so it does not happen again.")],
        "why": N_("Expired certificates break trust and often reveal forgotten, unpatched systems."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "tls_config": {
        "title": N_("Strengthen the TLS configuration"),
        "steps": [N_("Turn off TLS 1.0 and 1.1 and weak ciphers."),
                  N_("Enable TLS 1.2 and 1.3 only, then re-test.")],
        "why": N_("Weak TLS settings can let attackers read or tamper with traffic."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "internal_host": {
        "title": N_("Remove test and admin systems from the internet"),
        "steps": [N_("Put admin, test, staging and VPN-test hosts behind a VPN or single sign-on."),
                  N_("Delete DNS records for systems that are no longer used.")],
        "why": N_("Test and admin systems are often less protected than production and expose internal tools."),
        "effort": "days", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "stolen_staff": {
        "title": N_("Reset stolen staff logins and enforce MFA"),
        "steps": [N_("Force a password reset for the affected staff accounts and end their sessions."),
                  N_("Enforce MFA on the services where the logins were used."),
                  N_("Clean or rebuild the infected computers before staff log in again.")],
        "why": N_("Stolen working logins let attackers walk straight in, without hacking anything."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 1},
    "stolen_users": {
        "title": N_("Protect customer accounts with stolen logins"),
        "steps": [N_("Ask affected users to change passwords and offer MFA."),
                  N_("Watch for unusual logins and block reused passwords.")],
        "why": N_("Customers' stolen logins enable account takeover and fraud on the vendor's platform."),
        "effort": "days", "owner": "vendor_dev", "verify": "proof", "priority": 3},
    "breach": {
        "title": N_("Get the vendor's breach report"),
        "steps": [N_("Ask the vendor for the root cause and what was fixed after the breach."),
                  N_("Check whether any of your data or staff accounts were included."),
                  N_("Make sure your contract has a breach notification clause.")],
        "why": N_("A past breach shows what went wrong once; you need proof it cannot happen the same way again."),
        "effort": "quick", "owner": "customer", "verify": "proof", "priority": 3},
}

EFFORT_LABELS = {"quick": N_("Quick (hours)"), "days": N_("Days"), "project": N_("Project (weeks)")}
OWNER_LABELS = {"vendor_it": N_("Vendor IT team"), "vendor_dev": N_("Vendor developers"),
                "customer": N_("You (the customer)")}
VERIFY_LABELS = {"rescan": N_("Checked automatically by the next scan"),
                 "proof": N_("Ask the vendor for proof")}

RDP_PORTS = {3389}
DB_PORTS = {1433, 1521, 3306, 5432, 5984, 6379, 7474, 9042, 9200, 9300, 11211, 27017, 27018, 28017}
SHARE_PORTS = {139, 445, 2049}
CLEARTEXT_PORTS = {21, 23, 5800, 5900, 5901}
SSH_PORTS = {22}


def fix_key(f):
    """Which fix applies to one finding from changes.extract(), or None."""
    kind = f["kind"]
    if kind == "port":
        if f["severity"] == "info":
            return None
        port = int(f["fp"].rsplit("|", 1)[-1])
        if port in RDP_PORTS:
            return "remote_desktop"
        if port in DB_PORTS:
            return "database"
        if port in SHARE_PORTS:
            return "file_sharing"
        if port in CLEARTEXT_PORTS:
            return "cleartext_service"
        if port in SSH_PORTS:
            return "ssh"
        return "exposed_service"
    if kind == "cve":
        if f.get("value") == "kev":
            return "cve_exploited"
        return "cve_patch" if f["severity"] in ("high", "medium") else None
    if kind == "cert-untrusted":
        return "cert_untrusted"
    if kind == "cert-expired":
        return "cert_expired"
    if kind == "tls":
        return "tls_config" if f["severity"] in ("high", "medium", "low") and f.get("value") not in ("T", "M") else None
    if kind == "host":
        return "internal_host" if f["severity"] == "medium" else None
    if kind == "breach":
        return "breach"
    if kind == "stolen":
        if not f.get("value"):
            return None
        return "stolen_staff" if f["fp"].endswith("employees") else "stolen_users"
    if kind == "stolen-host":
        return "stolen_staff" if "|staff|" in f["fp"] else "stolen_users"
    return None


def get(key):
    return {"key": key, **FIXES[key]} if key in FIXES else None


def for_finding(f):
    k = fix_key(f)
    return get(k) if k else None


def recommend(dims):
    """Fix cards for one scan, worst first, each with the findings it covers."""
    if not dims:
        return []
    cards = {}
    for f in changes.extract(dims).values():
        k = fix_key(f)
        if not k:
            continue
        card = cards.setdefault(k, {**get(k), "findings": []})
        card["findings"].append(f)
    out = list(cards.values())
    for c in out:
        c["findings"].sort(key=lambda f: (changes.SEVERITY_ORDER.get(f["severity"], 9), f["label"]))
    out.sort(key=lambda c: (c["priority"], -len(c["findings"])))
    return out


def export(cards):
    """Plain English data for the JSON export."""
    return [{"fix": c["title"], "steps": c["steps"], "why": c["why"], "effort": c["effort"], "owner": c["owner"],
             "verify": c["verify"], "findings": [f["label"] for f in c["findings"]]} for c in cards]
