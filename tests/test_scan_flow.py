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

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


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

    @patch("scanner.abuseipdb.collect", side_effect=fake_abuse)
    @patch("scanner.lookalike.collect", side_effect=fake_lookalike)
    @patch("scanner.posture.collect", side_effect=fake_posture)
    @patch("scanner.certs.collect", side_effect=fake_certs)
    @patch("scanner.subdomains.collect", side_effect=fake_surface)
    @patch("scanner.infostealers.collect", side_effect=fake_stealers)
    @patch("scanner.shodan.collect", side_effect=fake_shodan)
    @patch("scanner.ssllabs.collect", side_effect=fake_ssllabs)
    @patch("scanner.hibp.collect", side_effect=fake_hibp)
    def test_scan_saves_real_vendor(self, *_):
        resp = self.submit()
        self.assertEqual(resp.status_code, 302)
        scan_id = int(resp.headers["Location"].rstrip("/").split("/")[-1])
        s = self.wait_for(scan_id)
        self.assertEqual(s["status"], "complete")
        # scoring v4: weighted over the 5 sources that answered: (40 x .13 + 5 x .13) / 0.90 = 6.5; no critical floor
        # x (Fintech 1.25 x Payments 1.15 = 1.4375) = 9.3 -> 9
        self.assertEqual(s["overall"], 9)

        page = self.client.get(f"/vendors/{s['vendor_id']}").get_data(as_text=True)
        self.assertIn("acme.com", page)
        self.assertIn("Grade A across 1 endpoint", page)
        self.assertIn("No infostealer infections", page)
        self.assertNotIn("Sample data", page)

        listing = self.client.get("/vendors").get_data(as_text=True)
        self.assertNotIn("northwind-pay.example", listing)   # samples hidden once real data exists

    @patch("scanner.abuseipdb.collect", side_effect=fake_abuse)
    @patch("scanner.lookalike.collect", side_effect=fake_lookalike)
    @patch("scanner.posture.collect", side_effect=fake_posture)
    @patch("scanner.certs.collect", side_effect=fake_certs)
    @patch("scanner.subdomains.collect", side_effect=fake_surface)
    @patch("scanner.infostealers.collect", side_effect=fake_stealers)
    @patch("scanner.shodan.collect", side_effect=fake_shodan)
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
        self.assertIn("Enter a valid vendor domain", resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main()


class TestLanguage(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        from app import create_app
        with patch("collectors.breach_watch.refresh_in_background"):
            self.app = create_app()

    def tearDown(self):
        os.remove(self.db)

    def page(self, client, **headers):
        with patch("collectors.breach_watch.refresh_in_background"):
            return client.get("/", headers=headers).get_data(as_text=True)

    def test_choice_sticks_on_another_address_or_browser(self):
        first = self.app.test_client()
        first.get("/lang/fr", headers={"Referer": "http://localhost/"})
        self.assertIn('lang="fr"', self.page(first))
        # a second client has no cookie, like 127.0.0.1 versus localhost
        other = self.app.test_client()
        self.assertIn('lang="fr"', self.page(other, **{"Accept-Language": "en"}))

    def test_switch_back_to_english(self):
        c = self.app.test_client()
        c.get("/lang/fr")
        c.get("/lang/en")
        self.assertIn('lang="en"', self.page(c))
        self.assertIn('lang="en"', self.page(self.app.test_client()))

    def test_unknown_language_ignored(self):
        c = self.app.test_client()
        c.get("/lang/xx")
        self.assertIn('lang="en"', self.page(c, **{"Accept-Language": "en"}))


class TestCrashIsolation(unittest.TestCase):
    def test_one_crashing_source_does_not_lose_the_others(self):
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            import config
            config.Config.DATABASE_PATH = db
            from app import create_app
            with patch("collectors.breach_watch.refresh_in_background"):
                app = create_app()
            c = app.test_client()
            with patch("scanner.subdomains.collect", side_effect=RuntimeError("boom")), \
                 patch("scanner.infostealers.collect", side_effect=fake_stealers), \
                 patch("scanner.hibp.collect", side_effect=fake_hibp), \
                 patch("scanner.ssllabs.collect", side_effect=fake_ssllabs), \
                 patch("scanner.shodan.collect", side_effect=fake_shodan), \
                 patch("scanner.certs.collect", side_effect=fake_certs), \
                 patch("scanner.posture.collect", side_effect=fake_posture), \
                 patch("scanner.lookalike.collect", side_effect=fake_lookalike), \
                 patch("scanner.abuseipdb.collect", side_effect=fake_abuse), \
                 patch("collectors.breach_watch.refresh_in_background"):
                resp = c.post("/scan", data={"domain": "acme.com", "sector": "Other"})
                scan_id = resp.headers["Location"].rstrip("/").split("/")[-1]
                for _ in range(50):
                    s = c.get(f"/api/scans/{scan_id}").get_json()
                    if s["status"] != "running":
                        break
                    time.sleep(0.05)
            self.assertEqual(s["status"], "complete")
            self.assertIn("failed unexpectedly", s["findings"]["crtsh"]["error"])
            self.assertIn("hibp", s["findings"])
            time.sleep(0.2)
        finally:
            os.remove(db)
