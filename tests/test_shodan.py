"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_shodan.py: offline tests for the exposed services collector
"""

import unittest
from unittest.mock import MagicMock

import requests

from collectors import shodan


def response(status=200, body=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body
    if status >= 400 and status != 404:
        r.raise_for_status.side_effect = requests.HTTPError(str(status))
    else:
        r.raise_for_status.return_value = None
    return r


def session_for(records):
    """records: {ip: InternetDB body or None for 404}"""
    s = MagicMock()
    s.get.side_effect = lambda url, timeout=None: (
        response(404, {"detail": "No information available"}) if records.get(url.rsplit("/", 1)[1]) is None
        else response(200, records[url.rsplit("/", 1)[1]]))
    return s


WEB_ONLY = {"ip": "203.0.113.10", "ports": [80, 443], "tags": [], "vulns": [], "hostnames": ["acme.com"], "cpes": []}
RDP_FTP = {"ip": "203.0.113.20", "ports": [21, 443, 3389, 9999], "tags": [],
           "vulns": ["CVE-2023-0001", "CVE-2024-0002"], "hostnames": [], "cpes": ["cpe:/a:vendor:ftpd:1.0"]}
CDN = {"ip": "198.51.100.5", "ports": [80, 443, 8080, 8443, 2083], "tags": ["cdn"], "vulns": [], "hostnames": [], "cpes": []}


class TestScoring(unittest.TestCase):
    def test_web_only_is_clean(self):
        score, summary = shodan.score_hosts([{"ip": WEB_ONLY["ip"], "data": WEB_ONLY}])
        self.assertEqual(score, 0)
        self.assertIn("Only expected services open (80, 443)", shodan.describe(summary))

    def test_rdp_and_ftp_score_high_and_are_named(self):
        score, summary = shodan.score_hosts([{"ip": RDP_FTP["ip"], "data": RDP_FTP}])
        self.assertEqual(score, 40 + 20 + 2)   # RDP + FTP + one unexpected port (9999)
        text = shodan.describe(summary)
        self.assertIn("RDP (3389) on 203.0.113.20", text)
        self.assertIn("FTP (21)", text)
        self.assertIn("2 potential CVEs", text)
        self.assertEqual(summary["cves"], ["CVE-2023-0001", "CVE-2024-0002"])

    def test_cdn_ports_are_not_alarming(self):
        score, _ = shodan.score_hosts([{"ip": CDN["ip"], "data": CDN}])
        self.assertLessEqual(score, 15)

    def test_same_service_on_two_ips_counts_once(self):
        other = dict(RDP_FTP, ip="203.0.113.21")
        one, _ = shodan.score_hosts([{"ip": RDP_FTP["ip"], "data": RDP_FTP}])
        two, _ = shodan.score_hosts([{"ip": RDP_FTP["ip"], "data": RDP_FTP}, {"ip": other["ip"], "data": other}])
        self.assertEqual(one, two)

    def test_unknown_to_shodan(self):
        score, summary = shodan.score_hosts([{"ip": "2001:db8::1", "data": None}])
        self.assertEqual(score, 0)
        self.assertIn("no record", shodan.describe(summary))


class TestCollect(unittest.TestCase):
    def test_full_run_with_ipv4_and_ipv6(self):
        session = session_for({"203.0.113.20": RDP_FTP, "2001:db8::1": None})
        out = shodan.collect("www.Acme.com", session=session, resolver=lambda d: ["203.0.113.20", "2001:db8::1"])
        self.assertIsNone(out["error"])
        self.assertEqual(out["source"], "shodan")
        self.assertEqual(out["dimension"], "ports")
        self.assertEqual(out["raw"]["hosts_checked"], 2)
        self.assertEqual(out["raw"]["hosts"][1]["ip_version"], "IPv6")

    def test_no_dns_record_is_error(self):
        out = shodan.collect("acme.com", session=MagicMock(), resolver=lambda d: [])
        self.assertIn("no public IP", out["error"])

    def test_server_error_is_reported(self):
        s = MagicMock()
        s.get.return_value = response(503)
        out = shodan.collect("acme.com", session=s, resolver=lambda d: ["203.0.113.10"])
        self.assertIn("InternetDB request failed", out["error"])

    def test_resolver_skips_private_addresses(self):
        import socket
        from unittest.mock import patch
        fake = [(socket.AF_INET, 0, 0, "", ("10.0.0.5", 0)), (socket.AF_INET, 0, 0, "", ("8.8.8.8", 0))]
        with patch("socket.getaddrinfo", return_value=fake):
            self.assertEqual(shodan.resolve("acme.com"), ["8.8.8.8"])


if __name__ == "__main__":
    unittest.main()
