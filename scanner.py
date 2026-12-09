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

from collectors import hibp, nvd, shodan, ssllabs
from db import repository as repo

# Sources live today. DeHashed (optional) follows.
SOURCES = ["hibp", "shodan", "nvd", "ssllabs"]


def _run(db_path, scan_id, domain, settings):
    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            shodan_job = pool.submit(shodan.collect, domain)

            def nvd_after_shodan():
                # NVD enriches the CVE IDs that Shodan found, so it waits for Shodan
                found = shodan_job.result()
                return nvd.collect((found.get("raw") or {}).get("cves", []),
                                   settings.get("NVD_API_KEY"), db_path)

            futures = {
                pool.submit(hibp.collect, domain, settings["HIBP_USER_AGENT"]): "hibp",
                shodan_job: "shodan",
                pool.submit(nvd_after_shodan): "nvd",
                pool.submit(ssllabs.collect, domain, settings["SSLLABS_EMAIL"]): "ssllabs",
            }
            for fut in as_completed(futures):
                res = fut.result()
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
