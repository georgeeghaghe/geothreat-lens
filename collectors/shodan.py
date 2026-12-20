"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

shodan.py: exposed services collector (Layer 1, "ports" dimension)

1. Resolve the vendor's domain (and www.) to its IPv4 and IPv6 addresses.
2. Look each address up in Shodan InternetDB: https://internetdb.shodan.io/<ip>
   - free, no API key, updated weekly
   - free for non-commercial use (fine for this free, open-source tool)
3. Score what is exposed: remote access, file sharing and databases open to the
   internet are serious; ordinary web and mail ports are expected.

Passive only: this asks Shodan what it already saw. It never connects to the
vendor's servers itself.

Known CVE IDs that InternetDB reports are kept in the evidence for the NVD
collector to enrich with severity, so they are not scored twice here.

Run on its own:  python -m collectors.shodan example.com
"""

import ipaddress
import socket
import sys

import requests

from collectors.common import normalise_domain, result

API = "https://internetdb.shodan.io"
TIMEOUT = 15
MAX_IPS = 25            # addresses looked up per scan (domain plus live subdomains)

# port -> (service, risk points, why it matters)
RISKY_PORTS = {
    23: ("Telnet", 40, "unencrypted remote login"),
    3389: ("RDP", 40, "Windows remote desktop, a top ransomware entry point"),
    5900: ("VNC", 40, "remote desktop, often weakly protected"),
    445: ("SMB", 40, "Windows file sharing"),
    139: ("NetBIOS", 30, "legacy Windows file sharing"),
    2375: ("Docker API", 40, "unauthenticated container control"),
    6379: ("Redis", 35, "database often left without a password"),
    9200: ("Elasticsearch", 35, "search database, frequent cause of data leaks"),
    27017: ("MongoDB", 35, "database, frequent cause of data leaks"),
    11211: ("Memcached", 30, "cache server abused for DDoS and data exposure"),
    5984: ("CouchDB", 30, "database"),
    3306: ("MySQL", 30, "database reachable from the internet"),
    5432: ("PostgreSQL", 30, "database reachable from the internet"),
    1433: ("MS SQL", 30, "database reachable from the internet"),
    1521: ("Oracle DB", 30, "database reachable from the internet"),
    21: ("FTP", 20, "file transfer, often unencrypted"),
    161: ("SNMP", 20, "device management that can leak configuration"),
    110: ("POP3", 8, "mail without encryption"),
    143: ("IMAP", 8, "mail without encryption"),
    2082: ("cPanel", 10, "hosting control panel"),
    2083: ("cPanel", 10, "hosting control panel"),
    8080: ("HTTP alt", 5, "secondary web service, often an admin or test site"),
    8443: ("HTTPS alt", 5, "secondary web service, often an admin panel"),
    3000: ("Dev server", 10, "development server left online"),
    8000: ("Dev server", 8, "development or admin service"),
    8888: ("Dev server", 8, "development or notebook server"),
    22: ("SSH", 5, "remote shell; fine if keys only and patched"),
    # AI services: usually no login by default, and they can expose models, prompts and company data
    11434: ("Ollama AI", 30, "AI model server with no login by default: anyone can use, pull or delete models"),
    8265: ("Ray dashboard", 35, "AI compute cluster dashboard; unauthenticated job submission has been exploited in the wild"),
    6333: ("Qdrant vector DB", 30, "AI vector database, often holding company documents, frequently left without a key"),
    19530: ("Milvus vector DB", 30, "AI vector database, often holding company documents"),
    7860: ("Gradio AI app", 20, "AI demo app, often an internal prototype left online"),
    8188: ("ComfyUI", 20, "AI image generation server with no login by default"),
}
# Subset of RISKY_PORTS that are AI services (their own fix card)
AI_PORTS = {11434, 8265, 6333, 19530, 7860, 8188}
# Ports every public website or mail server is expected to have
EXPECTED_PORTS = {25, 53, 80, 443, 465, 587, 993, 995}
OTHER_PORT_POINTS = 2      # each unexpected port not listed above
OTHER_PORT_CAP = 15


# ---------------------------------------------------------------- lookups

def resolve(domain):
    """All public IPv4 and IPv6 addresses for the domain and its www host."""
    found = []
    # Ask for IPv4 and IPv6 separately: on a network without IPv6, a combined
    # lookup can silently hide the vendor's IPv6 addresses.
    for host in (domain, f"www.{domain}"):
        infos = []
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                infos += socket.getaddrinfo(host, None, family, proto=socket.IPPROTO_TCP)
            except (socket.gaierror, OSError):
                continue
        for info in infos:
            ip = info[4][0].split("%")[0]
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_global and ip not in found:
                found.append(ip)
    return found[:MAX_IPS]


def lookup(ip, session):
    """InternetDB record for one IP, or None if Shodan has nothing on it."""
    resp = session.get(f"{API}/{ip}", timeout=TIMEOUT)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    return resp.json()


# ---------------------------------------------------------------- scoring

SHARED_MIN_OTHERS = 3     # other organisations' domains on one address = shared platform


def registrable(host):
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in ("co.uk", "org.uk", "com.au", "co.nz", "com.br", "co.za", "co.jp"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def shared_platform(shodan_hostnames, domain):
    """True when an address visibly serves several other organisations and not the vendor:
    its open ports belong to the hosting provider, not to the vendor."""
    if not domain:
        return False
    names = [h.lower() for h in shodan_hostnames or []]
    if any(n == domain or n.endswith("." + domain) for n in names):
        return False
    others = {registrable(n) for n in names if "." in n}
    return len(others) >= SHARED_MIN_OTHERS


def score_hosts(hosts, domain=None):
    """hosts: list of {"ip", "data" (InternetDB record or None), optional "names" (our hostnames)}."""
    evidence = []
    worst_by_service = {}
    other_ports = set()
    cves = set()

    for h in hosts:
        data = h.get("data") or {}
        ports = sorted(set(data.get("ports") or []))
        tags = data.get("tags") or []
        behind_cdn = "cdn" in tags
        shared = shared_platform(data.get("hostnames"), domain)
        risky = []
        for p in ports:
            if p in RISKY_PORTS:
                service, points, why = RISKY_PORTS[p]
                if behind_cdn:
                    points = min(points, 5)   # a CDN edge answers on many ports by design
                if shared:
                    points = 0                # the hosting provider's ports, not the vendor's
                risky.append({"port": p, "service": service, "points": points, "why": why})
                if not shared:
                    worst_by_service[service] = max(worst_by_service.get(service, 0), points)
            elif p not in EXPECTED_PORTS and not behind_cdn and not shared:
                other_ports.add(p)
        vulns = sorted(data.get("vulns") or [])
        if not shared:
            cves.update(vulns)                # software of a shared platform is the provider's
        evidence.append({
            "ip": h["ip"],
            "names": h.get("names") or [],
            "ip_version": "IPv6" if ":" in h["ip"] else "IPv4",
            "known": bool(h.get("data")),
            "ports": ports,
            "risky": risky,
            "hostnames": (data.get("hostnames") or [])[:5],
            "tags": tags,
            "cpes": (data.get("cpes") or [])[:12],
            "vulns": vulns[:80],
            "shared": shared,
            "cve_count": len(vulns),
        })

    score = sum(worst_by_service.values())
    score += min(OTHER_PORT_CAP, OTHER_PORT_POINTS * len(other_ports))
    summary = {
        "hosts": evidence,
        "risky_services": sorted(worst_by_service, key=lambda s: -worst_by_service[s]),
        "other_ports": sorted(other_ports),
        "cves": sorted(cves),
        "hosts_checked": len(hosts),
        "hosts_known": sum(1 for h in evidence if h["known"]),
    }
    return min(100, score), summary


def describe(summary):
    n, known = summary["hosts_checked"], summary["hosts_known"]
    if known == 0:
        return f"Shodan has no record of the {n} address{'es' if n != 1 else ''} checked (nothing exposed that it has seen)"

    def where(h):
        return f"{h['names'][0]} ({h['ip']})" if h.get("names") else h["ip"]

    serious = sorted(
        ((r["points"], f"{r['service']} ({r['port']}) on {where(h)}")
         for h in summary["hosts"] if not h.get("shared") for r in h["risky"] if r["points"] >= 20),
        key=lambda x: -x[0])
    serious = [text for _, text in serious]
    all_ports = sorted({p for h in summary["hosts"] for p in h["ports"]})
    if serious:
        text = "Exposed: " + "; ".join(serious[:3])
        if len(serious) > 3:
            text += f" and {len(serious) - 3} more"
    elif summary["risky_services"]:
        text = "Minor exposure: " + ", ".join(summary["risky_services"][:4])
    else:
        text = "Only expected services open (" + ", ".join(str(p) for p in all_ports[:6]) + ")"
    text += f" across {known} of {n} address{'es' if n != 1 else ''}"
    shared = sum(1 for h in summary["hosts"] if h.get("shared"))
    if shared:
        text += f" ({shared} on shared hosting platforms, not counted)"
    if summary["cves"]:
        text += f"; {len(summary['cves'])} potential CVE{'s' if len(summary['cves']) != 1 else ''} from service versions"
    return text


# ---------------------------------------------------------------- entry point

def addresses(domain, surface_hosts, resolver):
    """{ip: [hostnames]} for the domain itself plus every live subdomain found."""
    by_ip = {}
    for ip in resolver(domain):
        by_ip.setdefault(ip, []).append(domain)
    for h in surface_hosts or []:
        for ip in h.get("ips") or []:
            names = by_ip.setdefault(ip, [])
            if h["host"] not in names:
                names.append(h["host"])
    return dict(list(by_ip.items())[:MAX_IPS])


def collect(domain, session=None, resolver=resolve, surface_hosts=None):
    """Run the exposure check for one vendor and its live subdomains. Never raises."""
    http = session or requests.Session()
    try:
        domain = normalise_domain(domain)
        by_ip = addresses(domain, surface_hosts, resolver)
        if not by_ip:
            return result("shodan", "ports", error=f"{domain} has no public IP address in DNS")
        hosts = [{"ip": ip, "names": names, "data": lookup(ip, http)} for ip, names in by_ip.items()]
        score, summary = score_hosts(hosts, domain)
        return result("shodan", "ports", score, describe(summary), summary)
    except ValueError as e:
        return result("shodan", "ports", error=str(e))
    except requests.RequestException as e:
        return result("shodan", "ports", error=f"Shodan InternetDB request failed: {e}")


if __name__ == "__main__":
    import json

    target = sys.argv[1] if len(sys.argv) > 1 else "esaip.org"
    print(json.dumps(collect(target), indent=2))
