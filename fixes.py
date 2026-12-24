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
import compliance
import proof


def N_(text):
    return text


FIXES = {
    "remote_desktop": {
        "title": N_("Close or restrict remote desktop"),
        "steps": [N_("Remove remote desktop from direct internet access."),
                  N_("Put it behind a VPN or a zero-trust access gateway with MFA."),
                  N_("Check the logs for unknown logins since it was exposed.")],
        "impact": N_("An attacker guesses or reuses a stolen password, logs in to the server remotely, then spreads to other systems or launches ransomware."),
        "attack": [("T1133", "External Remote Services"), ("T1110", "Brute Force"), ("T1486", "Data Encrypted for Impact")],
        "why": N_("Exposed remote desktop is one of the most common entry points for ransomware."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "database": {
        "title": N_("Take the database off the internet"),
        "steps": [N_("Block the database port at the firewall so only application servers can reach it."),
                  N_("Require strong authentication and turn off default or anonymous accounts."),
                  N_("Check whether data was accessed while it was exposed.")],
        "impact": N_("An attacker connects directly to the database, copies or deletes customer data, or encrypts it and demands a ransom."),
        "attack": [("T1190", "Exploit Public-Facing Application"), ("T1110", "Brute Force"), ("T1530", "Data from Cloud Storage")],
        "why": N_("A database reachable from the internet can be read, copied or wiped directly."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "file_sharing": {
        "title": N_("Close file sharing to the internet"),
        "steps": [N_("Block SMB and NetBIOS ports at the internet edge."),
                  N_("Use a secure file transfer service instead if files must be shared.")],
        "impact": N_("An attacker uses a known flaw or a weak password to read shared files, plant malware, or spread across the vendor's network."),
        "attack": [("T1210", "Exploitation of Remote Services"), ("T1021.002", "SMB/Windows Admin Shares")],
        "why": N_("Internet-facing file sharing has been abused by worms and ransomware for years."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "cleartext_service": {
        "title": N_("Replace unencrypted remote access"),
        "steps": [N_("Turn off Telnet, FTP or VNC on internet-facing hosts."),
                  N_("Use SSH or SFTP with keys, or a VPN, instead.")],
        "impact": N_("An attacker on the network path reads passwords in clear text, or guesses them, and takes control of the host."),
        "attack": [("T1040", "Network Sniffing"), ("T1110", "Brute Force")],
        "why": N_("These services send passwords in clear text or are easy to brute force."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "ssh": {
        "title": N_("Harden or restrict SSH"),
        "steps": [N_("Allow SSH only from known addresses or through a VPN."),
                  N_("Use key-based login and turn off password login."),
                  N_("Keep the SSH server patched.")],
        "impact": N_("An attacker runs automated password guessing or uses a flaw in an old SSH version to get a shell on the server."),
        "attack": [("T1133", "External Remote Services"), ("T1110", "Brute Force")],
        "why": N_("Open SSH attracts constant password guessing and exploits for old versions."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "exposed_service": {
        "title": N_("Review the exposed service"),
        "steps": [N_("Confirm the service must be reachable from the internet."),
                  N_("If not, block it at the firewall; if yes, patch it and require authentication.")],
        "impact": N_("An attacker probes the service for default settings or known flaws and uses it as a way in."),
        "attack": [("T1190", "Exploit Public-Facing Application")],
        "why": N_("Every unnecessary open service adds attack surface."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "cve_exploited": {
        "title": N_("Patch the actively exploited vulnerability now"),
        "steps": [N_("Apply the vendor patch or the mitigation in the CISA advisory immediately."),
                  N_("If patching is not possible, take the affected service offline or isolate it."),
                  N_("Look for signs of compromise, since attackers are already using this flaw.")],
        "impact": N_("Attackers already have working tools for this flaw. An unpatched system can be taken over remotely, often within hours of being found."),
        "attack": [("T1190", "Exploit Public-Facing Application"), ("T1210", "Exploitation of Remote Services")],
        "why": N_("This vulnerability is on the CISA list of flaws being exploited in real attacks."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 0},
    "cve_patch": {
        "title": N_("Patch the vulnerable software"),
        "steps": [N_("Upgrade the affected software to a fixed version."),
                  N_("Confirm the version banner changes after patching, or explain a backported fix.")],
        "impact": N_("An attacker looks up the public details of the flaw and uses them against the outdated software to break in or crash the service."),
        "attack": [("T1190", "Exploit Public-Facing Application")],
        "why": N_("Known vulnerabilities with public details are the first thing attackers try."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 2},
    "cert_untrusted": {
        "title": N_("Install a valid, trusted certificate"),
        "steps": [N_("Issue a certificate from a public authority for the exact hostname."),
                  N_("Install the full certificate chain on every address, IPv4 and IPv6.")],
        "impact": N_("Users and systems learn to ignore certificate warnings, which makes it easier for an attacker to impersonate the site and steal logins."),
        "attack": [("T1557", "Adversary-in-the-Middle"), ("T1566", "Phishing")],
        "why": N_("Browsers warn users, and people learn to click through warnings, which helps phishing."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "cert_chain": {
        "title": N_("Send the full certificate chain"),
        "steps": [N_("Configure the web server to send the intermediate certificate together with the site certificate (the full chain file from the certificate authority)."),
                  N_("Check every host on the same server or load balancer, then test again with an SSL checker.")],
        "impact": N_("Browsers often repair the missing link, but apps, APIs, payment systems and older devices refuse the connection, and people learn to click through certificate errors."),
        "attack": [("T1557", "Adversary-in-the-Middle")],
        "why": N_("The server leaves out the intermediate certificate that links its certificate to a trusted authority."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "cert_expired": {
        "title": N_("Renew the expired certificate"),
        "steps": [N_("Renew the certificate or remove the host if it is no longer used."),
                  N_("Automate renewal, for example with ACME, so it does not happen again.")],
        "impact": N_("The forgotten system behind the expired certificate is likely unpatched and unmonitored, an easy first foothold for an attacker."),
        "attack": [("T1190", "Exploit Public-Facing Application"), ("T1557", "Adversary-in-the-Middle")],
        "why": N_("Expired certificates break trust and often reveal forgotten, unpatched systems."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "tls_config": {
        "title": N_("Strengthen the TLS configuration"),
        "steps": [N_("Turn off TLS 1.0 and 1.1 and weak ciphers."),
                  N_("Enable TLS 1.2 and 1.3 only, then re-test.")],
        "impact": N_("An attacker in a position to intercept traffic may read or change data sent to the vendor."),
        "attack": [("T1557", "Adversary-in-the-Middle"), ("T1040", "Network Sniffing")],
        "why": N_("Weak TLS settings can let attackers read or tamper with traffic."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "internal_host": {
        "title": N_("Remove test and admin systems from the internet"),
        "steps": [N_("Put admin, test, staging and VPN-test hosts behind a VPN or single sign-on."),
                  N_("Delete DNS records for systems that are no longer used.")],
        "impact": N_("An attacker reaches admin or test tools that were never meant to be public, which often have weaker passwords and unpatched software."),
        "attack": [("T1133", "External Remote Services"), ("T1190", "Exploit Public-Facing Application")],
        "why": N_("Test and admin systems are often less protected than production and expose internal tools."),
        "effort": "days", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "stolen_staff": {
        "title": N_("Reset stolen staff logins and enforce MFA"),
        "steps": [N_("Force a password reset for the affected staff accounts and end their sessions."),
                  N_("Enforce MFA on the services where the logins were used."),
                  N_("Clean or rebuild the infected computers before staff log in again.")],
        "impact": N_("An attacker logs in with a working staff password, with no hacking needed, and uses that access to reach email, internal systems or your data."),
        "attack": [("T1078", "Valid Accounts"), ("T1555", "Credentials from Password Stores"), ("T1114", "Email Collection")],
        "why": N_("These passwords were stolen by infostealer malware on infected computers and circulate on criminal markets. Working logins let attackers walk straight in."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 1},
    "stolen_users": {
        "title": N_("Protect customer accounts with stolen logins"),
        "steps": [N_("Ask affected users to change passwords and offer MFA."),
                  N_("Watch for unusual logins and block reused passwords.")],
        "impact": N_("An attacker takes over customer accounts on the vendor's platform to commit fraud or steal personal data."),
        "attack": [("T1078", "Valid Accounts"), ("T1110.004", "Credential Stuffing")],
        "why": N_("Customers' stolen logins enable account takeover and fraud on the vendor's platform."),
        "effort": "days", "owner": "vendor_dev", "verify": "proof", "priority": 3},
    "breach": {
        "title": N_("Get the vendor's breach report"),
        "steps": [N_("Ask the vendor for the root cause and what was fixed after the breach."),
                  N_("Check whether any of your data or staff accounts were included."),
                  N_("Make sure your contract has a breach notification clause.")],
        "impact": N_("Data from the past breach may still be used for phishing or password reuse, and the same weakness may still exist."),
        "attack": [("T1589.001", "Gather Victim Identity Information: Credentials"), ("T1566", "Phishing")],
        "why": N_("A past breach shows what went wrong once; you need proof it cannot happen the same way again."),
        "effort": "quick", "owner": "customer", "verify": "proof", "priority": 3},
    "ai_service": {
        "title": N_("Take the exposed AI service off the internet"),
        "steps": [N_("Block the AI service port at the firewall, or bind it to localhost only."),
                  N_("If remote access is needed, put it behind a VPN or an authenticating reverse proxy."),
                  N_("Check what models, documents or prompts it held, and rotate any keys stored on the server.")],
        "impact": N_("Anyone on the internet uses the vendor's AI service for free, reads the documents or prompts it holds, or runs their own jobs on the vendor's servers."),
        "attack": [("T1190", "Exploit Public-Facing Application"), ("T1496", "Resource Hijacking"), ("T1530", "Data from Cloud Storage")],
        "why": N_("AI servers such as Ollama, Ray and vector databases usually have no login by default, and thousands are exposed online."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 1},
    "abuse_reports": {
        "title": N_("Investigate servers reported for attacking others"),
        "steps": [N_("Ask the vendor whether these addresses are theirs alone or shared with other customers of their host."),
                  N_("If the server is theirs, check it for malware, unknown accounts and outgoing traffic, and rebuild it if compromised."),
                  N_("Ask for the outcome in writing before giving the vendor access to your data.")],
        "impact": N_("A server that attacks or spams others may already be controlled by criminals, who could use the same access to reach your data through the vendor."),
        "attack": [("T1584", "Compromise Infrastructure"), ("T1496", "Resource Hijacking")],
        "why": N_("Several independent organisations reported attacks, spam or scanning coming from the vendor's addresses."),
        "effort": "days", "owner": "vendor_it", "verify": "proof", "priority": 2},
    "lookalike_domains": {
        "title": N_("Watch and take down look-alike domains"),
        "steps": [N_("Check who owns each look-alike domain (registry lookup link) and whether the vendor registered it."),
                  N_("Report domains used for fraud to the registrar or host for takedown, and register the most obvious ones defensively."),
                  N_("Tell finance teams on both sides to confirm any change of bank details by phone, using a known number.")],
        "impact": N_("A criminal emails your staff from a domain that looks like the vendor's, with a fake invoice or new bank details, and the payment goes to the criminal."),
        "attack": [("T1583.001", "Acquire Infrastructure: Domains"), ("T1566", "Phishing"), ("T1656", "Impersonation")],
        "why": N_("SPF and DMARC protect only the vendor's real domain; look-alike domains bypass them completely."),
        "effort": "days", "owner": "customer", "verify": "rescan", "priority": 2},
    "email_spoofing": {
        "title": N_("Stop criminals sending email as the vendor"),
        "steps": [N_("Publish one SPF record listing the vendor's real mail senders, ending in -all (or ~all while testing)."),
                  N_("Publish a DMARC record, start with p=quarantine and move to p=reject, with reports (rua) to a monitored mailbox."),
                  N_("Sign all outgoing email with DKIM, including mail sent by marketing and billing services.")],
        "impact": N_("A criminal sends an email that looks like it really comes from the vendor, for example a fake invoice or a change of bank details, and your staff pay the criminal."),
        "attack": [("T1566", "Phishing"), ("T1656", "Impersonation")],
        "why": N_("Without SPF and an enforced DMARC policy, anyone can send email that appears to come from the vendor's domain."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 2},
    "hsts": {
        "title": N_("Force secure connections with HSTS"),
        "steps": [N_("Send the header Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response."),
                  N_("Redirect all plain HTTP requests to HTTPS."),
                  N_("When stable, consider adding the domain to the browser HSTS preload list.")],
        "impact": N_("On public Wi-Fi, an attacker downgrades a user's first visit to unencrypted HTTP and steals their login or session."),
        "attack": [("T1557", "Adversary-in-the-Middle"), ("T1539", "Steal Web Session Cookie")],
        "why": N_("Without HSTS, browsers may connect over unencrypted HTTP before being redirected."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "web_headers": {
        "title": N_("Add the standard browser security headers"),
        "steps": [N_("Add a Content-Security-Policy that only allows the vendor's own scripts."),
                  N_("Block framing by other sites with frame-ancestors 'none' (or X-Frame-Options: DENY)."),
                  N_("Add X-Content-Type-Options: nosniff.")],
        "impact": N_("An attacker injects a malicious script into a page, or hides the site inside a fake page, to steal logins and sessions from users."),
        "attack": [("T1189", "Drive-by Compromise"), ("T1539", "Steal Web Session Cookie")],
        "why": N_("These headers are free browser defences that limit the damage of a website flaw."),
        "effort": "days", "owner": "vendor_dev", "verify": "rescan", "priority": 3},
    "dnssec": {
        "title": N_("Sign the domain with DNSSEC"),
        "steps": [N_("Turn on DNSSEC signing at the DNS provider."),
                  N_("Publish the DS record at the domain registrar."),
                  N_("Check that answers validate, for example with dnsviz.net.")],
        "impact": N_("An attacker who can tamper with DNS answers sends users or email to a server they control."),
        "attack": [("T1557", "Adversary-in-the-Middle")],
        "why": N_("DNSSEC lets resolvers detect forged DNS answers for the domain."),
        "effort": "days", "owner": "vendor_it", "verify": "rescan", "priority": 3},
    "security_txt": {
        "title": N_("Publish a security contact (security.txt)"),
        "steps": [N_("Publish /.well-known/security.txt with a Contact line (email or form) and an Expires date (RFC 9116)."),
                  N_("Make sure someone reads and answers that contact.")],
        "impact": N_("A researcher who finds a flaw cannot report it privately, so it stays open longer or is published before it is fixed."),
        "attack": [],
        "why": N_("A clear reporting channel means flaws reach the vendor before attackers use them. The EU Cyber Resilience Act expects one for products."),
        "effort": "quick", "owner": "vendor_it", "verify": "rescan", "priority": 3},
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
AI_PORTS = {11434, 8265, 6333, 19530, 7860, 8188}


def port_fix(port):
    if port in AI_PORTS:
        return "ai_service"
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


def fix_key(f):
    """Which fix applies to one finding from changes.extract(), or None."""
    kind = f["kind"]
    if kind == "port":
        if f["severity"] == "info":
            return None
        return port_fix(int(f["fp"].rsplit("|", 1)[-1]))
    if kind == "cve":
        if f["severity"] == "info":
            return None                                    # unlikely match (cve_match.py)
        if f.get("value") == "kev":
            return "cve_exploited"
        return "cve_patch" if f["severity"] in ("high", "medium") else None
    if kind == "cert-untrusted":
        return "cert_untrusted"
    if kind == "cert-expired":
        return "cert_expired"
    if kind == "cert-host":
        if f.get("value") == "chain_incomplete":
            return "cert_chain"
        return "cert_expired" if f.get("value") in ("expired", "expiring") else "cert_untrusted"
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
    if kind == "posture":
        return POSTURE_FIX.get(f["fp"].split("|", 1)[1])
    if kind == "lookalike":
        return "lookalike_domains" if f["severity"] != "info" else None
    if kind == "abuse":
        return "abuse_reports" if f["severity"] in ("high", "medium") or (f.get("value") or 0) >= 25 else None
    return None


POSTURE_FIX = {"spf": "email_spoofing", "dmarc": "email_spoofing", "hsts": "hsts", "csp": "web_headers",
               "clickjacking": "web_headers", "nosniff": "web_headers", "dnssec": "dnssec",
               "security_txt": "security_txt"}


SEVERITY = {0: "critical", 1: "high", 2: "high", 3: "medium"}


def severity(card):
    """Critical, high or medium for a fix card, from its priority and the worst finding it covers."""
    if card["priority"] == 0:
        return "critical"
    if any(f.get("severity") == "high" for f in card.get("findings") or []):
        return "high"
    return SEVERITY.get(card["priority"], "medium")


def attack_url(tid):
    """Link to the MITRE ATT&CK page of a technique, e.g. T1110.004 -> .../T1110/004/."""
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def get(key):
    return {"key": key, **FIXES[key]} if key in FIXES else None


def for_finding(f):
    k = fix_key(f)
    return get(k) if k else None


def recommend(dims, domain=None):
    """Fix cards for one scan, worst first, each with the findings it covers.

    Every finding carries its proof: confidence, source, time, command, links (proof.py).
    """
    if not dims:
        return []
    cards = {}
    for f in proof.attach(list(changes.extract(dims).values()), dims, domain):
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
    return [{"fix": c["title"], "steps": c["steps"], "why": c["why"], "impact": c["impact"],
             "attack_techniques": [f"{t} {n}" for t, n in c["attack"]], "effort": c["effort"], "owner": c["owner"],
             "verify": c["verify"], "evidence_relevant_to": compliance.as_text(c["key"]),
             "findings": [{"finding": f["label"], **(f.get("proof") or {})} for f in c["findings"]]} for c in cards]
