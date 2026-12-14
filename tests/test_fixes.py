"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_fixes.py: built-in standard fixes per finding type
"""

import unittest

import changes
import fixes


def dims():
    return {
        "ports": {"score": 60, "error": None, "evidence": {"hosts": [
            {"ip": "203.0.113.20", "names": ["vpn.acme.example"], "ports": [443, 3389, 3306, 22],
             "risky": [{"port": 3389, "service": "RDP", "points": 40},
                       {"port": 3306, "service": "MySQL", "points": 35},
                       {"port": 22, "service": "SSH", "points": 8}]}]}},
        "cves": {"score": 80, "error": None, "evidence": {"cves": [
            {"id": "CVE-2021-44228", "cvss": 10.0, "kev": True},
            {"id": "CVE-2024-0001", "cvss": 7.5, "kev": False},
            {"id": "CVE-2024-0002", "cvss": 3.1, "kev": False}]}},
        "tls": {"score": 60, "error": None, "evidence": {"endpoints": [
            {"ip": "2001:db8::1", "grade": "T", "certificate": {"trusted": False, "subject": "other.example"}},
            {"ip": "203.0.113.20", "grade": "A+", "certificate": {"trusted": True}}]}},
        "breach": {"score": 20, "error": None, "evidence": {"breaches": [{"title": "Acme", "date": "2025-03-01"}]}},
        "credentials": {"score": 50, "error": None, "evidence": {
            "employees": 12, "users": 0,
            "employee_login_hosts": [{"host": "mail.acme.example", "count": 5}]}},
        "surface": {"score": None, "error": None, "evidence": {"hosts": [
            {"host": "vpn-test.acme.example", "sensitive": ["test", "vpn"]},
            {"host": "www.acme.example", "sensitive": [], "cert_expired": True}]}},
    }


class FixTests(unittest.TestCase):
    def setUp(self):
        self.found = changes.extract(dims())

    def key(self, fp):
        return fixes.fix_key(self.found[fp])

    def test_ports_map_to_the_right_fix(self):
        self.assertEqual(self.key("port|203.0.113.20|3389"), "remote_desktop")
        self.assertEqual(self.key("port|203.0.113.20|3306"), "database")
        self.assertEqual(self.key("port|203.0.113.20|22"), "ssh")
        self.assertIsNone(self.key("port|203.0.113.20|443"))      # normal web port, no fix

    def test_cves(self):
        self.assertEqual(self.key("cve|CVE-2021-44228"), "cve_exploited")
        self.assertEqual(self.key("cve|CVE-2024-0001"), "cve_patch")
        self.assertIsNone(self.key("cve|CVE-2024-0002"))          # low severity

    def test_tls_and_hosts(self):
        self.assertEqual(self.key("cert-untrusted|2001:db8::1"), "cert_untrusted")
        self.assertIsNone(self.key("tls|203.0.113.20"))            # A+ needs nothing
        self.assertEqual(self.key("host|vpn-test.acme.example"), "internal_host")
        self.assertIsNone(self.key("host|www.acme.example"))
        self.assertEqual(self.key("cert-expired|www.acme.example"), "cert_expired")

    def test_people_and_breaches(self):
        self.assertEqual(self.key("stolen|employees"), "stolen_staff")
        self.assertIsNone(self.key("stolen|users"))                 # zero users, no fix
        self.assertEqual(self.key("stolen-host|staff|mail.acme.example"), "stolen_staff")
        self.assertEqual(self.key("breach|Acme"), "breach")

    def test_recommend_groups_and_orders(self):
        cards = fixes.recommend(dims())
        keys = [c["key"] for c in cards]
        self.assertEqual(keys[0], "cve_exploited")                  # worst first
        self.assertEqual(len(keys), len(set(keys)))                  # one card per fix
        staff = next(c for c in cards if c["key"] == "stolen_staff")
        self.assertEqual(len(staff["findings"]), 2)

    def test_every_fix_is_complete(self):
        for key, f in fixes.FIXES.items():
            with self.subTest(fix=key):
                self.assertTrue(f["title"] and f["why"] and f["impact"] and len(f["steps"]) >= 2)
                self.assertIn(f["effort"], fixes.EFFORT_LABELS)
                self.assertIn(f["owner"], fixes.OWNER_LABELS)
                self.assertIn(f["verify"], fixes.VERIFY_LABELS)

    def test_empty_scan(self):
        self.assertEqual(fixes.recommend(None), [])
        self.assertEqual(fixes.recommend({}), [])


if __name__ == "__main__":
    unittest.main()
