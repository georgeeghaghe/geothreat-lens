"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

collectors/certs.py: the exact certificate each host presents

For the main domain and every live subdomain, open an HTTPS connection on
port 443, the same as a browser visiting the page, and record the certificate
the server actually presents: who it is for, who issued it, serial number,
SHA-256 fingerprint, validity dates, and a status:

  valid          trusted, matches the name, not near expiry
  expiring       valid but expires within 14 days
  expired        past its end date
  name_mismatch  the certificate is for a different name
  chain_incomplete  the server does not send the intermediate certificate. Most
                 browsers repair this silently, but apps, APIs, payment and
                 older systems refuse the connection
  untrusted      not trusted for another reason (self-signed, unknown authority...)
  no_https       nothing answered on port 443
  not_public     the name points to a private or internal address; not
                 contacted, so a hostile DNS record cannot make this tool
                 connect into the user's own network

Each row links to the certificate's public record on crt.sh so anyone can verify it.
Nothing is sent to the host apart from a normal TLS handshake.
"""

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import security
from collectors.common import result

PORT = 443
TIMEOUT = 5
MAX_HOSTS = 50
WORKERS = 10
EXPIRY_WARNING_DAYS = 14


def _decode(der):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    cert = x509.load_der_x509_certificate(der)

    def cn(name):
        vals = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if vals:
            return vals[0].value
        org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return org[0].value if org else name.rfc4514_string()

    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=timezone.utc)
    sha256 = cert.fingerprint(hashes.SHA256()).hex().upper()
    return {
        "subject": cn(cert.subject),
        "issuer": cn(cert.issuer),
        "names": sans[:20],
        "serial": format(cert.serial_number, "X"),
        "sha256": sha256,
        "valid_from": not_before.date().isoformat(),
        "valid_to": not_after.date().isoformat(),
        "self_signed": cert.issuer == cert.subject,
        "crtsh": f"https://crt.sh/?q={sha256}",
    }


def name_matches(host, names):
    host = host.lower()
    for n in names or []:
        n = n.lower()
        if n == host:
            return True
        if n.startswith("*.") and host.count(".") == n.count(".") and host.endswith(n[1:]):
            return True
    return False


def incomplete_chain(error, cert):
    """'unable to get local issuer certificate' on a certificate from a public authority
    (not self-signed) means the server left out the intermediate certificate."""
    return "unable to get local issuer" in (error or "").lower() and not (cert or {}).get("self_signed")


def check_host(host, now=None):
    """One host -> row. Never raises."""
    now = now or datetime.now(timezone.utc)
    row = {"host": host, "status": "no_https", "ip": None, "cert": None, "error": None}
    # 1. Fetch the certificate without judging it, so even a broken one is recorded
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with security.connect_public(host, PORT, TIMEOUT) as sock:
            row["ip"] = sock.getpeername()[0]
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        row["cert"] = _decode(der)
    except PermissionError as e:
        row["status"] = "not_public"
        row["error"] = str(e)[:120]
        return row
    except (OSError, ValueError) as e:
        row["error"] = str(e)[:120]
        return row
    # 2. Ask the system's trust store whether a browser would accept it
    trust_error = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((row["ip"], PORT), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as e:
        trust_error = getattr(e, "verify_message", None) or str(e)
    except (OSError, ValueError):
        pass
    cert = row["cert"]
    days = (datetime.fromisoformat(cert["valid_to"]).replace(tzinfo=timezone.utc) - now).days
    cert["days_left"] = days
    if days < 0:
        row["status"] = "expired"
    elif not name_matches(host, cert["names"] or [cert["subject"]]):
        row["status"] = "name_mismatch"
    elif trust_error and incomplete_chain(trust_error, cert):
        row["status"] = "chain_incomplete"
        row["error"] = trust_error[:160]
    elif trust_error:
        row["status"] = "untrusted"
        row["error"] = trust_error[:160]
    elif days <= EXPIRY_WARNING_DAYS:
        row["status"] = "expiring"
    else:
        row["status"] = "valid"
    return row


PROBLEMS = ("expired", "name_mismatch", "untrusted", "chain_incomplete", "expiring")


def collect(domain, surface_hosts=None):
    """Check the main domain and the live subdomains. Never raises."""
    try:
        hosts = [domain] + [h["host"] for h in (surface_hosts or []) if h.get("host") and h["host"] != domain]
        hosts = list(dict.fromkeys(hosts))[:MAX_HOSTS]
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            rows = list(pool.map(check_host, hosts))
        counts = {s: sum(1 for r in rows if r["status"] == s) for s in ("valid",) + PROBLEMS + ("no_https", "not_public")}
        bad = [r for r in rows if r["status"] in PROBLEMS]
        if bad:
            finding = f"{len(bad)} of {len(rows)} hosts present a problem certificate (e.g. {bad[0]['host']}: {bad[0]['status']})"
        else:
            finding = f"All {counts['valid']} hosts answering HTTPS present a valid certificate"
        return result("certs", "certs", None, finding,
                      {"hosts": rows, "counts": counts, "checked": len(rows),
                       "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")})
    except Exception as e:  # noqa: BLE001
        return result("certs", "certs", error=f"Certificate check failed: {e}")
