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

from collectors import hibp, shodan, ssllabs
from db import repository as repo

# Sources live today. NVD and DeHashed follow.
SOURCES = ["hibp", "shodan", "ssllabs"]


def _run(db_path, scan_id, domain, settings):
    jobs = {
        "hibp": lambda: hibp.collect(domain, settings["HIBP_USER_AGENT"]),
        "shodan": lambda: shodan.collect(domain),
        "ssllabs": lambda: ssllabs.collect(domain, settings["SSLLABS_EMAIL"]),
    }
    try:
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            futures = {pool.submit(fn): name for name, fn in jobs.items()}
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
