"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_scan_flow.py: end-to-end test of "Assess vendor" with fake collectors
(form -> background scan -> SQLite -> vendor pages). No internet needed.
"""

import os
import tempfile
import time
import unittest
from unittest.mock import patch

from collectors.common import result


def fake_hibp(domain, user_agent=None):
    return result("hibp", "breach", 40, "1 breach, most recent 2026-01-01", {"breach_count": 1})


def fake_ssllabs(domain, email=None):
    return result("ssllabs", "tls", 5, "Grade A across 1 endpoint", {"grade": "A"})


def failing_ssllabs(domain, email=None):
    return result("ssllabs", "tls", error="SSL Labs is busy")


class TestScanFlow(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.environ["DATABASE_PATH"] = self.db
        import config
        config.Config.DATABASE_PATH = self.db
        from app import create_app
        with patch("collectors.breach_watch.refresh_in_background"):
            self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        time.sleep(0.2)
        os.remove(self.db)

    def wait_for(self, scan_id):
        for _ in range(50):
            s = self.client.get(f"/api/scans/{scan_id}").get_json()
            if s["status"] != "running":
                return s
            time.sleep(0.05)
        self.fail("scan did not finish")

    def submit(self, **extra):
        data = {"domain": "https://www.Acme.com/login", "sector": "Fintech", "crown_jewels": ["Payments"]}
        data.update(extra)
        with patch("collectors.breach_watch.refresh_in_background"):
            return self.client.post("/scan", data=data)

    @patch("scanner.ssllabs.collect", side_effect=fake_ssllabs)
    @patch("scanner.hibp.collect", side_effect=fake_hibp)
    def test_scan_saves_real_vendor(self, *_):
        resp = self.submit()
        self.assertEqual(resp.status_code, 302)
        scan_id = int(resp.headers["Location"].rstrip("/").split("/")[-1])
        s = self.wait_for(scan_id)
        self.assertEqual(s["status"], "complete")
        # (40 + 5) / 2 = 22.5 x 1.25 x 1.15 = 32.3 -> 32
        self.assertEqual(s["overall"], 32)

        page = self.client.get(f"/vendors/{s['vendor_id']}").get_data(as_text=True)
        self.assertIn("acme.com", page)
        self.assertIn("Grade A across 1 endpoint", page)
        self.assertIn("Collector arrives in Phase 2", page)
        self.assertNotIn("Sample data", page)

        listing = self.client.get("/vendors").get_data(as_text=True)
        self.assertNotIn("northwind-pay.example", listing)   # samples hidden once real data exists

    @patch("scanner.ssllabs.collect", side_effect=failing_ssllabs)
    @patch("scanner.hibp.collect", side_effect=fake_hibp)
    def test_one_failed_source_still_completes(self, *_):
        resp = self.submit()
        scan_id = int(resp.headers["Location"].rstrip("/").split("/")[-1])
        s = self.wait_for(scan_id)
        self.assertEqual(s["status"], "complete")
        self.assertEqual(s["findings"]["ssllabs"]["error"], "SSL Labs is busy")

    def test_bad_domain_shows_error(self):
        resp = self.submit(domain="not a domain")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("not a valid domain", resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()
