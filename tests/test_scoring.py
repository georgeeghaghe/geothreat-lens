"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_scoring.py: the Layer 2 scoring engine
"""

import os
import sqlite3
import tempfile
import unittest
from datetime import date

import scoring
from db import repository as repo

TODAY = date(2026, 12, 9)
SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db", "schema.sql")


def dim(score, evidence=None):
    return {"score": score, "evidence": evidence or {}}


class TestWeightedAverage(unittest.TestCase):
    def test_weights_sum_to_one(self):
        self.assertAlmostEqual(sum(scoring.WEIGHTS.values()), 1.0)

    def test_missing_sources_are_left_out_not_zero(self):
        only_tls = scoring.assess({"tls": dim(50), "cves": dim(None)}, "Other", [], TODAY)
        self.assertEqual(only_tls["weighted"], 50)
        self.assertEqual(only_tls["scored"], 1)

    def test_vulnerabilities_weigh_more_than_breaches(self):
        cve_bad = scoring.assess({"cves": dim(80), "breach": dim(0)}, "Other", [], TODAY)
        breach_bad = scoring.assess({"cves": dim(0), "breach": dim(80)}, "Other", [], TODAY)
        self.assertGreater(cve_bad["weighted"], breach_bad["weighted"])

    def test_nothing_scored(self):
        out = scoring.assess({"tls": dim(None)}, "Other", [], TODAY)
        self.assertIsNone(out["overall"])


class TestCriticalFloors(unittest.TestCase):
    def clean(self):
        return {"breach": dim(0), "ports": dim(0), "cves": dim(0), "tls": dim(0)}

    def test_exploited_cve_cannot_be_averaged_away(self):
        d = self.clean()
        d["cves"] = dim(85, {"cves": [{"id": "CVE-2021-44228", "cvss": 10.0, "kev": True}]})
        out = scoring.assess(d, "Other", [], TODAY)
        self.assertLess(out["weighted"], 40)
        self.assertEqual(out["technical"], 85)
        self.assertTrue(out["raised_by_floor"])
        self.assertEqual(out["drivers"][0]["params"]["cve"], "CVE-2021-44228")

    def test_exposed_rdp(self):
        d = self.clean()
        d["ports"] = dim(40, {"hosts": [{"ip": "203.0.113.5", "risky": [
            {"service": "SSH", "port": 22, "points": 5}, {"service": "RDP", "port": 3389, "points": 40}]}]})
        out = scoring.assess(d, "Other", [], TODAY)
        self.assertEqual(out["technical"], 70)
        self.assertEqual(out["drivers"][0]["params"], {"service": "RDP", "host": "203.0.113.5"})

    def test_untrusted_certificate_like_esaip(self):
        d = self.clean()
        d["tls"] = dim(85, {"endpoints": [
            {"ip": "95.141.116.24", "grade": "A+", "certificate": {"trusted": True, "days_left": 60}},
            {"ip": "2001:1600::1", "grade": "T", "certificate": {"trusted": False, "days_left": 190}}]})
        out = scoring.assess(d, "Education", ["PII"], TODAY)
        self.assertEqual(out["technical"], 60)
        self.assertEqual(out["drivers"][0]["params"]["ip"], "2001:1600::1")
        self.assertEqual(out["overall"], 69)      # 60 x 1.05 x 1.1 = 69.3: medium, not high

    def test_old_breach_is_not_a_driver_recent_one_is(self):
        old = {"breaches": [{"date": "2015-01-01", "data_classes": ["Passwords"]}]}
        new = {"breaches": [{"date": "2026-06-01", "data_classes": ["Email addresses", "Passwords"]}]}
        self.assertEqual(scoring.find_drivers({"breach": dim(10, old)}, TODAY), [])
        drivers = scoring.find_drivers({"breach": dim(40, new)}, TODAY)
        self.assertEqual(drivers[0]["floor"], scoring.FLOOR_RECENT_SENSITIVE_BREACH)

    def test_worst_driver_first(self):
        d = {"cves": dim(85, {"cves": [{"id": "CVE-1", "cvss": 9.8, "kev": True}]}),
             "ports": dim(40, {"hosts": [{"ip": "x", "risky": [{"service": "RDP", "port": 3389, "points": 40}]}]})}
        drivers = scoring.find_drivers(d, TODAY)
        self.assertEqual([x["floor"] for x in drivers], [85, 70])

    def test_capped_at_100(self):
        d = {"cves": dim(85, {"cves": [{"id": "CVE-1", "cvss": 9.8, "kev": True}]})}
        self.assertEqual(scoring.assess(d, "Fintech", ["Payments"], TODAY)["overall"], 100)


class TestRescore(unittest.TestCase):
    def test_old_scans_rescored_once(self):
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            conn = sqlite3.connect(db)
            with open(SCHEMA, encoding="utf-8") as f:
                conn.executescript(f.read())
            conn.close()
            with repo.connect(db) as c:
                vid = repo.upsert_vendor(c, "acme.com", "Other", [], None)
                sid = repo.create_scan(c, vid)
                repo.save_finding(c, sid, {"source": "nvd", "dimension": "cves", "score": 85, "finding": "",
                                           "error": None, "raw": {"cves": [{"id": "CVE-1", "cvss": 10, "kev": True}]}})
                repo.save_finding(c, sid, {"source": "hibp", "dimension": "breach", "score": 0, "finding": "",
                                           "error": None, "raw": {}})
                c.execute("UPDATE scans SET status = 'complete', overall_score = 42 WHERE id = ?", (sid,))
            with repo.connect(db) as c:
                self.assertEqual(repo.rescore_all(c), 1)
                self.assertEqual(c.execute("SELECT overall_score FROM scans").fetchone()[0], 85)
                self.assertEqual(repo.rescore_all(c), 0)      # already on the current version
        finally:
            os.remove(db)


if __name__ == "__main__":
    unittest.main()
