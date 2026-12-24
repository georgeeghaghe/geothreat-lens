"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_dates.py: breach dates, age bands and recency weighting (decision 11 Dec)
"""

import unittest
from datetime import date

from collectors import hibp
import os

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet

TODAY = date(2026, 12, 11)


def breach(name, when, classes=("Email addresses", "Passwords"), count=50_000):
    return {"Name": name, "Title": name, "BreachDate": when, "AddedDate": when + "T00:00:00Z",
            "PwnCount": count, "DataClasses": list(classes), "IsVerified": True}


class AgeBandTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(hibp.age_band("2026-06-01", TODAY)[0], "recent")
        self.assertEqual(hibp.age_band("2024-06-01", TODAY)[0], "mid")
        self.assertEqual(hibp.age_band("2022-06-01", TODAY)[0], "older")
        self.assertEqual(hibp.age_band("2019-06-01", TODAY)[0], "history")

    def test_unknown_date_is_not_guessed(self):
        band, weight, days = hibp.age_band(None, TODAY)
        self.assertEqual(band, "unknown")
        self.assertIsNone(days)

    def test_history_breach_not_counted(self):
        score, summary = hibp.score_breaches([breach("Old", "2018-01-01")], TODAY)
        self.assertEqual(score, 0)
        self.assertFalse(summary["breaches"][0]["counted"])
        self.assertEqual(summary["bands"]["history"], 1)

    def test_recent_counts_more_than_mid(self):
        recent, _ = hibp.score_breaches([breach("A", "2026-05-01")], TODAY)
        mid, _ = hibp.score_breaches([breach("A", "2024-05-01")], TODAY)
        self.assertGreater(recent, mid)
        self.assertGreater(mid, 0)

    def test_items_keep_both_dates(self):
        _, summary = hibp.score_breaches([breach("A", "2026-05-01")], TODAY)
        item = summary["breaches"][0]
        self.assertEqual(item["date"], "2026-05-01")
        self.assertEqual(item["added"], "2026-05-01")
        self.assertEqual(item["band"], "recent")


class DatePageTests(unittest.TestCase):
    def setUp(self):
        import os
        import tempfile
        from unittest.mock import patch
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.patch = patch("collectors.breach_watch.refresh_in_background")
        self.patch.start()
        from app import create_app
        self.app = create_app()

    def tearDown(self):
        import os
        import time
        self.patch.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def test_overview_shows_breach_dates_and_bands(self):
        for lang, words in (("en", ["Happened", "Last 12 months", "history only", "Observed"]),
                            ("fr", ["Survenue", "12 derniers mois", "historique", "Observé"])):
            c = self.app.test_client()
            c.set_cookie(key="lang", value=lang)
            html = c.get("/vendors/1").get_data(as_text=True)
            for w in words:
                self.assertIn(w, html, f"{lang}: {w}")


if __name__ == "__main__":
    unittest.main()
