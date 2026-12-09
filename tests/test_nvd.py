"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_nvd.py: offline tests for the NVD vulnerabilities collector
"""

import os
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock

import requests

from collectors import nvd

SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db", "schema.sql")


def cve_body(cve_id, score=None, severity=None, kev=False, v2=False):
    metrics = {}
    if score is not None and not v2:
        metrics["cvssMetricV31"] = [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": severity}}]
    if score is not None and v2:
        metrics["cvssMetricV2"] = [{"type": "Primary", "baseSeverity": severity, "cvssData": {"baseScore": score}}]
    cve = {"id": cve_id, "published": "2021-12-10T10:15:09.143",
           "descriptions": [{"lang": "es", "value": "x"}, {"lang": "en", "value": f"Description of {cve_id}"}],
           "metrics": metrics}
    if kev:
        cve.update({"cisaExploitAdd": "2021-12-10", "cisaActionDue": "2021-12-24",
                    "cisaRequiredAction": "Apply updates per vendor instructions."})
    return {"vulnerabilities": [{"cve": cve}]}


def session_for(bodies):
    def get(url, params=None, headers=None, timeout=None):
        r = MagicMock()
        r.status_code = 200
        r.raise_for_status.return_value = None
        r.json.return_value = bodies.get(params["cveId"], {"vulnerabilities": []})
        return r
    s = MagicMock()
    s.get.side_effect = get
    return s


BODIES = {
    "CVE-2021-44228": cve_body("CVE-2021-44228", 10.0, "CRITICAL", kev=True),
    "CVE-2023-1111": cve_body("CVE-2023-1111", 7.5, "HIGH"),
    "CVE-2019-2222": cve_body("CVE-2019-2222", 5.0, "MEDIUM", v2=True),
}


class TestParsing(unittest.TestCase):
    def test_parse_v31_and_kev(self):
        item = nvd.parse(BODIES["CVE-2021-44228"]["vulnerabilities"][0]["cve"])
        self.assertEqual((item["cvss"], item["severity"], item["cvss_version"]), (10.0, "CRITICAL", "3.1"))
        self.assertTrue(item["kev"])
        self.assertEqual(item["kev_due"], "2021-12-24")
        self.assertEqual(item["description"], "Description of CVE-2021-44228")

    def test_parse_v2_severity_location(self):
        item = nvd.parse(BODIES["CVE-2019-2222"]["vulnerabilities"][0]["cve"])
        self.assertEqual((item["cvss"], item["severity"], item["cvss_version"]), (5.0, "MEDIUM", "2.0"))


class TestScoring(unittest.TestCase):
    def test_no_cves_is_zero(self):
        out = nvd.collect([])
        self.assertEqual(out["score"], 0)
        self.assertIn("No known vulnerabilities", out["finding"])

    def test_kev_forces_high_score(self):
        self.assertGreaterEqual(nvd.score_cves([{"cvss": 5.0, "kev": True}]), 85)

    def test_single_medium_is_moderate(self):
        self.assertEqual(nvd.score_cves([{"cvss": 5.0, "kev": False}]), 35)


class TestCollect(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(self.db)
        with open(SCHEMA, encoding="utf-8") as f:
            conn.executescript(f.read())
        conn.close()

    def tearDown(self):
        os.remove(self.db)

    def test_full_run_orders_exploited_first_and_describes(self):
        waits = []
        out = nvd.collect(list(BODIES) + ["not-a-cve"], api_key="k", db_path=self.db,
                          session=session_for(BODIES), sleep=waits.append)
        self.assertIsNone(out["error"])
        ids = [c["id"] for c in out["raw"]["cves"]]
        self.assertEqual(ids[0], "CVE-2021-44228")
        self.assertIn("1 actively exploited (CVE-2021-44228)", out["finding"])
        self.assertIn("1 critical", out["finding"])
        self.assertIn("1 high", out["finding"])
        self.assertEqual(waits, [nvd.DELAY_WITH_KEY] * 2)

    def test_cache_avoids_second_call(self):
        s = session_for(BODIES)
        nvd.collect(["CVE-2023-1111"], db_path=self.db, session=s, sleep=lambda _: None)
        nvd.collect(["CVE-2023-1111"], db_path=self.db, session=s, sleep=lambda _: None)
        self.assertEqual(s.get.call_count, 1)

    def test_api_key_header_sent(self):
        s = session_for(BODIES)
        nvd.collect(["CVE-2023-1111"], api_key="secret", session=s, sleep=lambda _: None)
        _, kwargs = s.get.call_args
        self.assertEqual(kwargs["headers"]["apiKey"], "secret")

    def test_without_key_waits_longer_and_caps(self):
        many = [f"CVE-2024-{1000 + i}" for i in range(40)]
        waits = []
        out = nvd.collect(many, session=session_for({}), sleep=waits.append)
        self.assertEqual(len(waits), nvd.MAX_LOOKUPS_NO_KEY - 1)
        self.assertTrue(all(w == nvd.DELAY_NO_KEY for w in waits))
        self.assertEqual(out["raw"]["total"], 40)

    def test_unreachable_nvd_is_error(self):
        s = MagicMock()
        s.get.side_effect = requests.ConnectionError("down")
        out = nvd.collect(["CVE-2023-1111", "CVE-2023-2222", "CVE-2023-3333"], session=s, sleep=lambda _: None)
        self.assertIn("could not be reached (down)", out["error"])


if __name__ == "__main__":
    unittest.main()
