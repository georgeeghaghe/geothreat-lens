"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

scanner.py: runs every OSINT collector for one scan, in parallel (Layer 1),
saves each finding as soon as it arrives, then scores the scan (Layer 2).
Runs in a background thread so the web page never freezes.
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from collectors import abuseipdb, certs, hibp, infostealers, lookalike, nvd, posture, shodan, ssllabs, subdomains
from db import repository as repo

# Order shown on the progress page. crtsh -> shodan -> nvd run as a chain;
# the others run in parallel with it.
SOURCES = ["crtsh", "certs", "shodan", "nvd", "hibp", "hudsonrock", "ssllabs", "posture", "lookalike", "abuseipdb"]


DIMENSION_OF = {"crtsh": "surface", "certs": "certs", "shodan": "ports", "nvd": "cves", "hibp": "breach",
                "hudsonrock": "credentials", "ssllabs": "tls",
                "posture": "posture", "lookalike": "lookalike",
                "abuseipdb": "abuse"}


def _crashed(source, error):
    return {"source": source, "dimension": DIMENSION_OF.get(source, source), "score": None,
            "finding": "", "raw": {}, "error": f"{source} failed unexpectedly: {error}"}


def _run(db_path, scan_id, domain, settings):
    try:
        with ThreadPoolExecutor(max_workers=10) as pool:
            surface_job = pool.submit(subdomains.collect, domain)

            def shodan_after_surface():
                # Exposed services for the domain AND every live subdomain found
                found = surface_job.result()
                return shodan.collect(domain, surface_hosts=(found.get("raw") or {}).get("hosts"))

            shodan_job = pool.submit(shodan_after_surface)

            def certs_after_surface():
                # The exact certificate each live subdomain presents
                found = surface_job.result()
                return certs.collect(domain, surface_hosts=(found.get("raw") or {}).get("hosts"))


            def nvd_after_shodan():
                # NVD enriches the CVE IDs that Shodan found, so it waits for Shodan
                found = shodan_job.result()
                return nvd.collect((found.get("raw") or {}).get("cves", []),
                                   settings.get("NVD_API_KEY"), db_path,
                                   hosts=(found.get("raw") or {}).get("hosts"))

            def abuse_after_shodan():
                # Abuse reports for the vendor addresses Shodan looked up
                found = shodan_job.result()
                ips = [h["ip"] for h in (found.get("raw") or {}).get("hosts") or [] if h.get("ip")]
                return abuseipdb.collect(domain, ips, settings.get("ABUSEIPDB_API_KEY"))

            futures = {
                surface_job: "crtsh",
                shodan_job: "shodan",
                pool.submit(certs_after_surface): "certs",
                pool.submit(nvd_after_shodan): "nvd",
                pool.submit(hibp.collect, domain, settings["HIBP_USER_AGENT"]): "hibp",
                pool.submit(infostealers.collect, domain): "hudsonrock",
                pool.submit(ssllabs.collect, domain, settings["SSLLABS_EMAIL"]): "ssllabs",
                pool.submit(posture.collect, domain): "posture",
                pool.submit(lookalike.collect, domain): "lookalike",
                pool.submit(abuse_after_shodan): "abuseipdb",
            }
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                except Exception as e:  # noqa: BLE001  one broken source must not lose the others
                    res = _crashed(futures[fut], e)
                with repo.connect(db_path) as conn:
                    repo.save_finding(conn, scan_id, res)
    finally:
        with repo.connect(db_path) as conn:
            repo.finish_scan(conn, scan_id)


def start_scan(db_path, domain, sector, crown_jewels, alert_email, settings):
    """Save the vendor, open a scan and run the collectors in the background.

    Returns the scan id straight away so the browser can show progress.
    """
    with repo.connect(db_path) as conn:
        vendor_id = repo.upsert_vendor(conn, domain, sector, crown_jewels, alert_email)
        scan_id = repo.create_scan(conn, vendor_id)
    threading.Thread(target=_run, args=(db_path, scan_id, domain, settings),
                     daemon=True, name=f"scan-{scan_id}").start()
    return scan_id


def run_now(db_path, vendor_id, domain, settings, scan_type="weekly"):
    """Scan an existing vendor and wait until it finishes (used by the weekly re-scan).

    Returns the scan id if the scan completed, otherwise None.
    """
    with repo.connect(db_path) as conn:
        scan_id = repo.create_scan(conn, vendor_id, scan_type)
    _run(db_path, scan_id, domain, settings)
    with repo.connect(db_path) as conn:
        row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return scan_id if row and row["status"] == "complete" else None
