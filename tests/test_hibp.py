"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_hibp.py: offline tests for the HIBP collector (no internet needed)
Run with:  python -m unittest discover tests -v
"""

import unittest
from datetime import date
from unittest.mock import MagicMock

from collectors import hibp
from collectors.common import normalise_domain

TODAY = date(2026, 12, 7)

RECENT_BAD = {
    "Name": "Acme2026", "Title": "Acme", "Domain": "acme.com", "BreachDate": "2026-03-01",
    "PwnCount": 2_500_000, "DataClasses": ["Email addresses", "Passwords", "Credit cards"],
    "IsVerified": True, "IsSpamList": False, "IsFabricated": False,
}
OLD_MINOR = {
    "Name": "Acme2015", "Title": "Acme forum", "Domain": "acme.com", "BreachDate": "2015-06-01",
    "PwnCount": 5_000, "DataClasses": ["Email addresses", "Usernames"],
    "IsVerified": True, "IsSpamList": False, "IsFabricated": False,
}
SPAM = {**OLD_MINOR, "Name": "SpamList", "IsSpamList": True}


def fake_session(status=200, body=None):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = body
    resp.headers = {}
    resp.raise_for_status.return_value = None
    session = MagicMock()
    session.get.return_value = resp
    return session


class TestDomain(unittest.TestCase):
    def test_cleans_urls(self):
        self.assertEqual(normalise_domain("https://www.Acme.com/login"), "acme.com")
        self.assertEqual(normalise_domain("  sub.acme.co.uk "), "sub.acme.co.uk")

    def test_rejects_garbage(self):
        for bad in ["", "not a domain", "localhost", "acme"]:
            with self.assertRaises(ValueError):
                normalise_domain(bad)


class TestScoring(unittest.TestCase):
    def test_no_breaches_scores_zero(self):
        score, summary = hibp.score_breaches([], TODAY)
        self.assertEqual(score, 0)
        self.assertEqual(summary["breach_count"], 0)

    def test_recent_sensitive_breach_scores_high(self):
        score, _ = hibp.score_breaches([RECENT_BAD], TODAY)
        self.assertGreaterEqual(score, 50)

    def test_old_minor_breach_scores_low(self):
        score, _ = hibp.score_breaches([OLD_MINOR], TODAY)
        self.assertLess(score, 15)

    def test_spam_lists_ignored(self):
        score, summary = hibp.score_breaches([SPAM], TODAY)
        self.assertEqual(score, 0)
        self.assertEqual(summary["breach_count"], 0)

    def test_score_capped_at_100(self):
        score, _ = hibp.score_breaches([RECENT_BAD] * 10, TODAY)
        self.assertEqual(score, 100)


class TestCollect(unittest.TestCase):
    def test_full_result_shape(self):
        out = hibp.collect("www.acme.com", session=fake_session(body=[RECENT_BAD, OLD_MINOR]), today=TODAY)
        self.assertIsNone(out["error"])
        self.assertEqual(out["source"], "hibp")
        self.assertEqual(out["dimension"], "breach")
        self.assertEqual(out["raw"]["breach_count"], 2)
        self.assertIn("2 breaches, most recent 2026-03-01", out["finding"])

    def test_sends_domain_and_user_agent(self):
        session = fake_session(body=[])
        hibp.collect("acme.com", user_agent="TestUA", session=session, today=TODAY)
        _, kwargs = session.get.call_args
        self.assertEqual(kwargs["params"], {"Domain": "acme.com"})
        self.assertEqual(kwargs["headers"]["User-Agent"], "TestUA")

    def test_bad_domain_returns_error_not_exception(self):
        out = hibp.collect("not a domain")
        self.assertIsNotNone(out["error"])
        self.assertIsNone(out["score"])


if __name__ == "__main__":
    unittest.main()
