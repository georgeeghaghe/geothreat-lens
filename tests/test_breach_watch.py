"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_breach_watch.py: offline tests for the Breach watch feed
"""

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import requests

from collectors import breach_watch

SCHEMA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db", "schema.sql")


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


CATALOGUE = [
    {"Name": "Old", "Title": "Old Co", "Domain": "old.com", "BreachDate": "2019-01-01",
     "AddedDate": iso(400), "PwnCount": 1000, "DataClasses": ["Email addresses"], "IsVerified": True},
    {"Name": "Newest", "Title": "Newest Co", "Domain": "newest.com", "BreachDate": "2026-11-01",
     "AddedDate": iso(1), "PwnCount": 3_000_000, "DataClasses": ["Passwords"], "IsVerified": True},
    {"Name": "Vendor", "Title": "Acme Payments", "Domain": "acme.com", "BreachDate": "2026-10-01",
     "AddedDate": iso(10), "PwnCount": 50_000, "DataClasses": ["Credit cards"], "IsVerified": True},
    {"Name": "Spam", "Title": "Spam list", "Domain": "", "BreachDate": "2026-11-20",
     "AddedDate": iso(0), "PwnCount": 9, "DataClasses": [], "IsSpamList": True},
]


def session_returning(body=None, error=None):
    resp = MagicMock()
    resp.json.return_value = body
    resp.raise_for_status.side_effect = error
    s = MagicMock()
    s.get.return_value = resp
    return s


class TestBreachWatch(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        conn = sqlite3.connect(self.db)
        with open(SCHEMA, encoding="utf-8") as f:
            conn.executescript(f.read())
        conn.close()  # Windows cannot delete a file that is still open

    def tearDown(self):
        os.remove(self.db)

    def test_empty_cache_is_stale(self):
        self.assertTrue(breach_watch.is_stale(self.db))
        self.assertEqual(breach_watch.latest(self.db), [])

    def test_refresh_saves_and_skips_spam(self):
        count = breach_watch.refresh(self.db, session=session_returning(CATALOGUE))
        self.assertEqual(count, 3)
        self.assertFalse(breach_watch.is_stale(self.db))

    def test_latest_is_newest_first(self):
        breach_watch.refresh(self.db, session=session_returning(CATALOGUE))
        titles = [b["title"] for b in breach_watch.latest(self.db, 2)]
        self.assertEqual(titles, ["Newest Co", "Acme Payments"])
        self.assertTrue(breach_watch.latest(self.db)[0]["url"].endswith("/Breach/Newest"))

    def test_vendor_match_includes_subdomains(self):
        breach_watch.refresh(self.db, session=session_returning(CATALOGUE))
        matches = breach_watch.vendor_matches(self.db, ["pay.acme.com", "other.com"])
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["vendor"], "pay.acme.com")

    def test_old_breaches_not_matched(self):
        breach_watch.refresh(self.db, session=session_returning(CATALOGUE))
        self.assertEqual(breach_watch.vendor_matches(self.db, ["old.com"]), [])

    def test_failed_refresh_keeps_old_cache(self):
        breach_watch.refresh(self.db, session=session_returning(CATALOGUE))
        with self.assertRaises(requests.HTTPError):
            breach_watch.refresh(self.db, session=session_returning(error=requests.HTTPError("503")))
        self.assertEqual(len(breach_watch.latest(self.db)), 3)


if __name__ == "__main__":
    unittest.main()
