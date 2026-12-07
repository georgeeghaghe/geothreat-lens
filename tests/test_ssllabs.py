"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_ssllabs.py: offline tests for the SSL Labs collector
"""

import unittest
from unittest.mock import MagicMock

from collectors import ssllabs

EMAIL = "tester@university.example.org"


def endpoint(grade, protocols=(("TLS", "1.2"), ("TLS", "1.3"))):
    return {"ipAddress": "203.0.113.10", "statusMessage": "Ready", "grade": grade, "hasWarnings": False,
            "details": {"protocols": [{"name": n, "version": v} for n, v in protocols]}}


def response(status=200, body=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body
    r.raise_for_status.return_value = None
    return r


def session_with(*bodies, status=200):
    s = MagicMock()
    s.get.side_effect = [response(status, b) for b in bodies]
    return s


class TestScoring(unittest.TestCase):
    def test_a_plus_is_lowest_risk(self):
        score, summary = ssllabs.score_report({"endpoints": [endpoint("A+")]})
        self.assertEqual(score, 0)
        self.assertEqual(summary["grade"], "A+")

    def test_worst_endpoint_wins(self):
        score, summary = ssllabs.score_report({"endpoints": [endpoint("A"), endpoint("C")]})
        self.assertEqual(summary["grade"], "C")
        self.assertEqual(score, 55)

    def test_old_protocols_add_risk(self):
        score, summary = ssllabs.score_report({"endpoints": [endpoint("A", [("TLS", "1.0"), ("TLS", "1.2")])]})
        self.assertEqual(score, 15)
        self.assertIn("TLS 1.0", summary["old_protocols"])

    def test_no_graded_endpoint_is_error(self):
        with self.assertRaises(ssllabs.SSLLabsError):
            ssllabs.score_report({"endpoints": [{"statusMessage": "Unable to connect to the server"}]})


class TestCollect(unittest.TestCase):
    def test_uses_cache_when_ready(self):
        s = session_with({"status": "READY", "endpoints": [endpoint("A")]})
        out = ssllabs.collect("acme.com", EMAIL, session=s, sleep=lambda _: None)
        self.assertIsNone(out["error"])
        self.assertEqual(out["score"], 5)
        self.assertEqual(s.get.call_count, 1)
        _, kwargs = s.get.call_args
        self.assertEqual(kwargs["headers"], {"email": EMAIL})
        self.assertEqual(kwargs["params"]["fromCache"], "on")

    def test_polls_until_ready(self):
        s = session_with({"status": "DNS"}, {"status": "IN_PROGRESS"},
                         {"status": "READY", "endpoints": [endpoint("B")]})
        waits = []
        out = ssllabs.collect("acme.com", EMAIL, session=s, sleep=waits.append)
        self.assertEqual(out["score"], 35)
        self.assertEqual(waits, [5, 10])

    def test_unregistered_email_is_clear_error(self):
        s = session_with({}, status=441)
        out = ssllabs.collect("acme.com", EMAIL, session=s, sleep=lambda _: None)
        self.assertIn("not registered", out["error"])

    def test_missing_email_skips_call(self):
        out = ssllabs.collect("acme.com", "you@example.com")
        self.assertIn("SSLLABS_EMAIL", out["error"])

    def test_assessment_error_reported(self):
        s = session_with({"status": "ERROR", "statusMessage": "Unable to resolve domain name"})
        out = ssllabs.collect("acme.com", EMAIL, session=s, sleep=lambda _: None)
        self.assertIn("Unable to resolve", out["error"])


if __name__ == "__main__":
    unittest.main()


class TestEvidence(unittest.TestCase):
    def test_untrusted_ipv6_endpoint_is_named_with_reason(self):
        import time
        future = int((time.time() + 86400 * 200) * 1000)
        report = {
            "certs": [
                {"id": "ok", "commonNames": ["acme.com"], "issuerSubject": "CN=Good CA", "notAfter": future, "issues": 0},
                {"id": "bad", "commonNames": ["*.host.example"], "issuerSubject": "CN=Old CA", "notAfter": future, "issues": 8},
            ],
            "endpoints": [
                {"ipAddress": "203.0.113.10", "statusMessage": "Ready", "grade": "A+",
                 "details": {"certChains": [{"certIds": ["ok"], "trustPaths": [{"trust": [{"isTrusted": True}]}]}]}},
                {"ipAddress": "2001:db8::1", "statusMessage": "Ready", "grade": "T",
                 "details": {"certChains": [{"certIds": ["bad"], "trustPaths": [{"trust": [
                     {"isTrusted": False, "trustErrorMessage": "invalid certificate [Fingerprint SHA256: ab]"}]}]}]}},
            ],
        }
        score, summary = ssllabs.score_report(report)
        text = ssllabs.describe(summary)
        self.assertEqual(score, 85)
        self.assertIn("1 of 2 endpoints (IPv6 2001:db8::1)", text)
        self.assertIn("hostname mismatch", text)
        self.assertIn("A+ on IPv4", text)
        bad = summary["endpoints"][1]["certificate"]
        self.assertEqual(bad["subject"], "*.host.example")
        self.assertEqual(bad["issuer"], "Old CA")
        self.assertFalse(bad["trusted"])
        self.assertEqual(bad["trust_errors"], ["invalid certificate"])


class TestTrustPaths(unittest.TestCase):
    def test_one_failing_alternative_chain_does_not_mark_untrusted(self):
        import time
        future = int((time.time() + 86400 * 60) * 1000)
        report = {
            "certs": [{"id": "c", "commonNames": ["*.acme.com"], "issuerSubject": "CN=Sectigo", "notAfter": future, "issues": 0}],
            "endpoints": [{"ipAddress": "203.0.113.10", "statusMessage": "Ready", "grade": "A+",
                           "details": {"certChains": [{"certIds": ["c"], "trustPaths": [
                               {"trust": [{"rootStore": "Mozilla", "isTrusted": True}]},
                               {"trust": [{"rootStore": "Java", "isTrusted": False,
                                           "trustErrorMessage": "path does not chain to a trusted anchor"}]},
                           ]}]}}],
        }
        _, summary = ssllabs.score_report(report)
        cert = summary["endpoints"][0]["certificate"]
        self.assertTrue(cert["trusted"])
        self.assertEqual(cert["trust_errors"], [])
