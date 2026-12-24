"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_pages.py: every page must render in every language, with sample data
and with real scans (running and finished). Catches template mistakes that
only show up in the browser.
"""

import os
import tempfile
import time
import unittest
from unittest.mock import patch

from collectors.common import result


def fake_certs(domain, surface_hosts=None):
    """No real network in tests."""
    return result("certs", "certs", None, "All 1 hosts answering HTTPS present a valid certificate",
                  {"hosts": [], "counts": {}, "checked": 0})


def fake_posture(domain):
    """No real network in tests."""
    return result("posture", "posture", None, "settings in place", {"checks": [], "checked_at": "2026-12-20 12:00 UTC"})


def fake_lookalike(domain):
    """No real network in tests."""
    return result("lookalike", "lookalike", None, "none", {"checked": 0, "found": []})


def fake_abuse(domain, ips, key):
    """No real network in tests."""
    return result("abuseipdb", "abuse", error="AbuseIPDB not configured (optional)")


def fake_surface(domain, **kwargs):
    return result("crtsh", "surface", None, "1 live host", {"hosts": [], "live_count": 1, "names_in_logs": 1,
                                                          "expired_certs": [], "sensitive_hosts": []})


def fake_stealers(domain, **kwargs):
    return result("hudsonrock", "credentials", 0, "No infostealer infections linked to this domain",
                  {"employees": 0, "users": 0})


def fake_shodan(domain, **kwargs):
    return result("shodan", "ports", 0, "Only expected services open (80, 443)", {"hosts": []})
from i18n import LANGUAGES

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


def slow_ssllabs(domain, email=None):
    time.sleep(0.5)
    return result("ssllabs", "tls", 5, "Grade A", {"endpoints": []})


def fake_hibp(domain, user_agent=None):
    return result("hibp", "breach", 20, "1 breach", {"breach_count": 1})


class TestEveryPage(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.patch = patch("collectors.breach_watch.refresh_in_background")
        self.patch.start()
        from app import create_app
        self.app = create_app()

    def tearDown(self):
        self.patch.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def get_all(self, client, urls):
        for url in urls:
            resp = client.get(url)
            self.assertIn(resp.status_code, (200, 404), f"{url} -> {resp.status_code}")
            self.assertNotIn("Traceback", resp.get_data(as_text=True), url)

    def test_sample_pages_in_every_language(self):
        urls = ["/", "/vendors", "/vendors/99", "/health", "/settings"]
        for vid in (1, 2, 3):
            urls += [f"/vendors/{vid}", f"/vendors/{vid}/reports", f"/vendors/{vid}/monitoring",
                     f"/vendors/{vid}/prediction", f"/vendors/{vid}/approval", f"/vendors/{vid}/approval/audit", f"/vendors/{vid}/report/executive/print", f"/vendors/{vid}/report/technical/print", f"/vendors/{vid}/report/procurement/print", f"/vendors/{vid}/export.json"]
        for code in LANGUAGES:
            c = self.app.test_client()
            c.set_cookie(key="lang", value=code)
            with self.subTest(lang=code):
                self.get_all(c, urls)

    @patch("scanner.abuseipdb.collect", side_effect=fake_abuse)
    @patch("scanner.lookalike.collect", side_effect=fake_lookalike)
    @patch("scanner.posture.collect", side_effect=fake_posture)
    @patch("scanner.certs.collect", side_effect=fake_certs)
    @patch("scanner.subdomains.collect", side_effect=fake_surface)
    @patch("scanner.infostealers.collect", side_effect=fake_stealers)
    @patch("scanner.shodan.collect", side_effect=fake_shodan)
    @patch("scanner.ssllabs.collect", side_effect=slow_ssllabs)
    @patch("scanner.hibp.collect", side_effect=fake_hibp)
    def test_scan_pages_in_every_language(self, *_):
        for code in LANGUAGES:
            c = self.app.test_client()
            c.set_cookie(key="lang", value=code)
            with self.subTest(lang=code):
                resp = c.post("/scan", data={"domain": f"{code}-test.com", "sector": "Retail"})
                scan_url = resp.headers["Location"]
                # progress page while the scan is still running
                self.get_all(c, [scan_url])
                scan_id = scan_url.rstrip("/").split("/")[-1]
                for _ in range(40):
                    s = c.get(f"/api/scans/{scan_id}").get_json()
                    if s["status"] != "running":
                        break
                    time.sleep(0.05)
                vid = s["vendor_id"]
                self.get_all(c, [scan_url, "/vendors", f"/vendors/{vid}", f"/vendors/{vid}/reports",
                                 f"/vendors/{vid}/monitoring", f"/vendors/{vid}/prediction"])


if __name__ == "__main__":
    unittest.main()
