"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_changes.py: the "What changed" timeline
"""

import os
import tempfile
import time
import unittest
from unittest.mock import patch

import changes
from collectors.common import result

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


def scan(ports=None, cves=None, grade="A", employees=0, hosts=None, tls_error=False):
    return {
        "ports": {"score": 0, "error": None, "evidence": {"hosts": [
            {"ip": "203.0.113.20", "names": ["staging.acme.com"], "ports": ports or [443],
             "risky": [{"port": 3389, "service": "RDP", "points": 40}] if 3389 in (ports or []) else []}]}},
        "cves": {"score": 0, "error": None, "evidence": {"cves": [{"id": c, "cvss": 9.8, "kev": False} for c in cves or []]}},
        "tls": ({"score": None, "error": "SSL Labs busy", "evidence": {}} if tls_error else
                {"score": 5, "error": None, "evidence": {"endpoints": [{"ip": "203.0.113.10", "grade": grade, "certificate": {"trusted": True}}]}}),
        "credentials": {"score": 0, "error": None, "evidence": {"employees": employees, "users": 0}},
        "surface": {"score": None, "error": None, "evidence": {"hosts": [{"host": h, "sensitive": []} for h in hosts or ["acme.com"]]}},
    }


class TestDiff(unittest.TestCase):
    def test_appeared_changed_gone(self):
        old = scan(ports=[443], cves=["CVE-2024-0001"], grade="A", employees=2, hosts=["acme.com", "old.acme.com"])
        new = scan(ports=[443, 3389], cves=[], grade="B", employees=5, hosts=["acme.com", "staging.acme.com"])
        d = changes.diff(old, new)
        appeared = [f["label"] for f in d["appeared"]]
        self.assertIn("RDP (3389) open on staging.acme.com (203.0.113.20)", appeared)
        self.assertIn("Live host staging.acme.com", appeared)
        self.assertEqual(d["appeared"][0]["severity"], "high")          # worst first
        gone = [f["label"] for f in d["gone"]]
        self.assertIn("CVE-2024-0001 (CVSS 9.8)", gone)
        self.assertIn("Live host old.acme.com", gone)
        moved = {f["label"]: (f["old_value"], f["value"]) for f in d["changed"]}
        self.assertEqual(moved["TLS grade on 203.0.113.10"], ("A", "B"))
        self.assertEqual(moved["Employee logins stolen by infostealers"], (2, 5))

    def test_failed_source_is_not_reported_as_fixed(self):
        old = scan(grade="T")
        new = scan(tls_error=True)
        d = changes.diff(old, new)
        self.assertEqual([f for f in d["gone"] if f["kind"].startswith("tls")], [])
        self.assertIn("tls", d["skipped_sources"])

    def test_identical_scans(self):
        d = changes.diff(scan(), scan())
        self.assertEqual((d["appeared"], d["changed"], d["gone"]), ([], [], []))
        self.assertGreater(d["unchanged"], 0)


def fake(source, dimension, score, finding, raw):
    return lambda *a, **k: result(source, dimension, score, finding, raw)


class TestTimelinePages(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.p = patch("collectors.breach_watch.refresh_in_background")
        self.p.start()
        from app import create_app
        self.client = create_app().test_client()

    def tearDown(self):
        self.p.stop()
        time.sleep(0.2)
        os.remove(self.db)

    def run_scan(self, ports):
        surface = {"hosts": [{"host": "acme.com", "ips": ["203.0.113.20"], "sensitive": [], "cert_expiry": None,
                              "cert_expired": False}], "live_count": 1, "names_in_logs": 1,
                   "expired_certs": [], "sensitive_hosts": []}
        hosts = {"hosts": [{"ip": "203.0.113.20", "names": ["acme.com"], "ports": ports, "known": True, "cve_count": 0,
                            "risky": [{"port": 3389, "service": "RDP", "points": 40, "why": "x"}] if 3389 in ports else [],
                            "hostnames": [], "tags": [], "cpes": []}], "cves": []}
        with patch("scanner.subdomains.collect", fake("crtsh", "surface", None, "1 live host", surface)), \
             patch("scanner.shodan.collect", fake("shodan", "ports", 40 if 3389 in ports else 0, "ports", hosts)), \
             patch("scanner.nvd.collect", fake("nvd", "cves", 0, "none", {"cves": []})), \
             patch("scanner.hibp.collect", fake("hibp", "breach", 0, "none", {"breaches": []})), \
             patch("scanner.infostealers.collect", fake("hudsonrock", "credentials", 0, "none", {"employees": 0, "users": 0})), \
             patch("scanner.ssllabs.collect", fake("ssllabs", "tls", 5, "Grade A", {"endpoints": []})), \
             patch("scanner.certs.collect", fake("certs", "certs", None, "none", {"hosts": []})), \
             patch("scanner.posture.collect", fake("posture", "posture", None, "none", {"checks": []})), \
             patch("scanner.lookalike.collect", fake("lookalike", "lookalike", None, "none", {"checked": 0, "found": []})), \
             patch("scanner.abuseipdb.collect", fake("abuseipdb", "abuse", None, "none", {"addresses": []})):
            resp = self.client.post("/scan", data={"domain": "acme.com", "sector": "Other"})
            sid = resp.headers["Location"].rstrip("/").split("/")[-1]
            for _ in range(60):
                s = self.client.get(f"/api/scans/{sid}").get_json()
                if s["status"] != "running":
                    return s
                time.sleep(0.05)

    def test_second_scan_shows_what_changed(self):
        first = self.run_scan([443])
        page = self.client.get(f"/vendors/{first['vendor_id']}/monitoring").get_data(as_text=True)
        self.assertIn("Run a second assessment", page)
        time.sleep(1.1)                                  # scans are ordered by time
        self.run_scan([443, 3389])
        vid = first["vendor_id"]
        page = self.client.get(f"/vendors/{vid}/monitoring").get_data(as_text=True)
        self.assertIn("RDP (3389) open on acme.com (203.0.113.20)", page)
        overview = self.client.get(f"/vendors/{vid}").get_data(as_text=True)
        self.assertIn("Since the previous scan", overview)
        # a reversed selection is normalised to oldest -> newest
        self.assertEqual(self.client.get(f"/vendors/{vid}/monitoring?from=2&to=1").status_code, 200)


if __name__ == "__main__":
    unittest.main()
