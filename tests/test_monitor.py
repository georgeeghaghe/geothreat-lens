"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_monitor.py: weekly re-scans, alert rules, deduplication and email (no network)
"""

import os
import tempfile
import time
import unittest
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

import monitor
import security
from collectors.common import result

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet

TODAY = date(2026, 12, 24)


def ports(open_ports):
    risky = [{"port": 3389, "service": "RDP", "points": 40}] if 3389 in open_ports else []
    return {"hosts": [{"ip": "203.0.113.20", "names": ["vpn.acme.example"], "ports": open_ports, "risky": risky}]}


def vendor(overall, drivers=None, vid=1):
    return {"id": vid, "overall": overall, "drivers": drivers or []}


CRIT = {"floor": 80, "dimension": "ports", "reason": "Remote desktop (RDP) open to the internet", "params": {}}


class RuleTests(unittest.TestCase):
    def test_score_rise_over_ten_only(self):
        kinds = [a["kind"] for a in monitor.detect(vendor(40), vendor(51), 9, None, TODAY)]
        self.assertEqual(kinds, ["score_rise"])
        self.assertEqual(monitor.detect(vendor(40), vendor(50), 9, None, TODAY), [])
        self.assertEqual(monitor.detect(vendor(60), vendor(30), 9, None, TODAY), [])   # a fall is not an alert

    def test_new_critical_only_when_new(self):
        a = monitor.detect(vendor(40), vendor(45, [CRIT]), 9, None, TODAY)
        self.assertEqual([x["kind"] for x in a], ["new_critical"])
        self.assertEqual(monitor.detect(vendor(40, [CRIT]), vendor(45, [CRIT]), 9, None, TODAY), [])
        weak = {**CRIT, "floor": 30}
        self.assertEqual(monitor.detect(vendor(40), vendor(45, [weak]), 9, None, TODAY), [])

    def test_no_scan_means_no_score_alerts(self):
        self.assertEqual(monitor.detect(vendor(40), vendor(90, [CRIT]), None, None, TODAY), [])

    def test_approval_alerts(self):
        state = {"approval": {"id": 3, "renewal_date": "2027-01-10"},
                 "conditions": [{"id": 5, "text": "Close RDP", "due_date": "2026-12-01", "state": "overdue"},
                                {"id": 6, "text": "MFA", "due_date": "2027-02-01", "state": "open"}]}
        a = monitor.detect(None, vendor(40), None, state, TODAY)
        self.assertEqual(sorted(x["kind"] for x in a), ["overdue", "renewal_soon"])
        soon = [x for x in a if x["kind"] == "renewal_soon"][0]
        self.assertEqual(soon["params"]["n"], 17)
        state["approval"]["renewal_date"] = "2026-12-24"
        self.assertIn("renewal_due", [x["kind"] for x in monitor.detect(None, vendor(40), None, state, TODAY)])
        state["approval"]["renewal_date"] = "2027-06-01"
        self.assertEqual([x["kind"] for x in monitor.detect(None, vendor(40), None, state, TODAY)], ["overdue"])

    def test_compose_has_no_secrets_and_formats(self):
        subject, body = monitor.compose("acme.example", [
            {"kind": "score_rise", "text": "Business risk rose %(n)s points, from %(old)s to %(new)s.",
             "params": {"n": 12, "old": 40, "new": 52}}], "http://localhost:5000/vendors/1/monitoring")
        self.assertIn("acme.example", subject)
        self.assertIn("rose 12 points, from 40 to 52", body)
        self.assertIn("/vendors/1/monitoring", body)


class StoreTests(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.patch = patch("collectors.breach_watch.refresh_in_background")
        self.patch.start()
        from app import create_app
        self.app = create_app()
        self.client = self.app.test_client()
        self.vid = self.scan([443])

    def tearDown(self):
        self.patch.stop()
        time.sleep(0.3)
        try:
            os.remove(self.db)
        except OSError:
            pass

    def conn(self):
        from db import repository as repo
        return repo.connect(self.db)

    def scan(self, open_ports, age_days=0):
        from db import repository as repo
        with self.conn() as conn:
            vid = repo.upsert_vendor(conn, "acme.example", "Finance", ["PII", "Payments"], None)
            sid = repo.create_scan(conn, vid)
            score = 60 if 3389 in open_ports else 0
            repo.save_finding(conn, sid, result("shodan", "ports", score, "ports", ports(open_ports)))
            repo.save_finding(conn, sid, result("hibp", "breach", 10, "1 breach", {"breach_count": 0}))
            repo.finish_scan(conn, sid)
            if age_days:
                old = (datetime.now(timezone.utc) - timedelta(days=age_days)).strftime("%Y-%m-%d %H:%M:%S")
                conn.execute("UPDATE scans SET scanned_at = ? WHERE id = ?", (old, sid))
        self.last_scan = sid
        return vid

    def test_due_vendors(self):
        with self.conn() as conn:
            self.assertEqual(monitor.due_vendors(conn), [])
            conn.execute("UPDATE scans SET scanned_at = datetime('now', '-8 days')")
            self.assertEqual([v["domain"] for v in monitor.due_vendors(conn)], ["acme.example"])
            conn.execute("INSERT INTO scans(vendor_id, status) VALUES (?, 'running')", (self.vid,))
            self.assertEqual(monitor.due_vendors(conn), [])            # a scan is already running

    def test_record_deduplicates(self):
        a = [{"kind": "overdue", "key": "overdue:1:2026-12-01", "text": "x", "params": {}}]
        with self.conn() as conn:
            self.assertEqual(len(monitor.record(conn, self.vid, a)), 1)
            self.assertEqual(monitor.record(conn, self.vid, a), [])
            self.assertEqual(len(monitor.list_alerts(conn, self.vid)), 1)

    def test_settings_validation_and_encryption(self):
        form = {"weekly": "1", "mail_host": "smtp.example.com", "mail_port": "587", "mail_security": "starttls",
                "mail_user": "alerts@example.com", "mail_password": "s3cret-pass", "mail_from": "alerts@example.com",
                "mail_to": "risk@example.com", "mail_lang": "fr"}
        with self.conn() as conn:
            monitor.save_settings(conn, form)
            stored = conn.execute("SELECT value FROM app_meta WHERE key = 'mail.password'").fetchone()["value"]
            self.assertTrue(security.is_encrypted(stored))
            self.assertNotIn("s3cret", stored)
            pub = monitor.public_settings(conn)
            self.assertTrue(pub["password_set"] and pub["email_ready"])
            self.assertNotIn("s3cret-pass", str(pub))
            self.assertEqual(monitor.mail_config(conn)["password"], "s3cret-pass")
            for bad in ({**form, "mail_to": "a@b.com\r\nBcc: x@y.z"}, {**form, "mail_port": "99999"},
                        {**form, "mail_host": "smtp.example.com:25"}):
                with self.assertRaises(ValueError):
                    monitor.save_settings(conn, bad)
            monitor.save_settings(conn, {**form, "weekly": None, "mail_password": ""})
            self.assertFalse(monitor.weekly_enabled(conn))
            self.assertEqual(monitor.mail_config(conn)["password"], "s3cret-pass")   # kept when left empty

    def test_run_check_rescans_and_alerts_once(self):
        with self.conn() as conn:
            conn.execute("UPDATE scans SET scanned_at = datetime('now', '-8 days')")
            monitor.save_settings(conn, {"weekly": "1", "mail_host": "smtp.example.com", "mail_port": "587",
                                         "mail_from": "alerts@example.com", "mail_to": "risk@example.com"})
        sent = []

        def rescan(row):
            self.scan([3389, 443])          # RDP appears: score rises and a critical driver is new
            return self.last_scan

        def fake_send(cfg, to, subject, body):
            sent.append((to, subject, body))

        summary = monitor.run_check(self.db, rescan, "http://localhost:5000", sender=fake_send)
        self.assertEqual(summary["rescanned"], 1)
        with self.conn() as conn:
            kinds = {a["kind"] for a in monitor.list_alerts(conn, self.vid)}
            self.assertTrue(kinds & {"score_rise", "new_critical"}, kinds)
            self.assertTrue(all(a["emailed_at"] for a in monitor.list_alerts(conn, self.vid)))
            self.assertIsNotNone(monitor.public_settings(conn)["last_check"])
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], "risk@example.com")
        self.assertNotIn("password", sent[0][2].lower())

        again = monitor.run_check(self.db, rescan, "http://localhost:5000", sender=fake_send)
        self.assertEqual(again["rescanned"], 0)          # the vendor was just scanned
        self.assertEqual(again["alerts"], 0)             # nothing new: no second email
        self.assertEqual(len(sent), 1)

    def test_email_failure_is_recorded_not_raised(self):
        with self.conn() as conn:
            monitor.save_settings(conn, {"weekly": "1", "mail_host": "smtp.example.com", "mail_port": "587",
                                         "mail_from": "alerts@example.com", "mail_to": "risk@example.com"})
            new = monitor.record(conn, self.vid, [{"kind": "overdue", "key": "k1", "text": "x", "params": {}}])

            def broken(*a):
                raise OSError("connection refused")
            v = {"id": self.vid, "domain": "acme.example", "alert_email": None}
            self.assertFalse(monitor.deliver(conn, v, new, "http://localhost:5000", sender=broken))
            self.assertIn("connection refused", monitor.list_alerts(conn, self.vid)[0]["email_error"])

    def test_no_email_without_settings(self):
        with self.conn() as conn:
            new = monitor.record(conn, self.vid, [{"kind": "overdue", "key": "k2", "text": "x", "params": {}}])
            v = {"id": self.vid, "domain": "acme.example", "alert_email": None}
            self.assertIsNone(monitor.deliver(conn, v, new, "http://localhost:5000", sender=lambda *a: 1 / 0))

    def test_weekly_off_skips_rescans_but_force_runs(self):
        with self.conn() as conn:
            conn.execute("UPDATE scans SET scanned_at = datetime('now', '-8 days')")
            monitor.save_settings(conn, {"weekly": None})
        calls = []
        monitor.run_check(self.db, lambda row: calls.append(row["id"]), "http://x")
        self.assertEqual(calls, [])
        monitor.run_check(self.db, lambda row: calls.append(row["id"]), "http://x", force=True)
        self.assertEqual(calls, [self.vid])

    def test_pages(self):
        page = self.client.get("/settings").get_data(as_text=True)
        self.assertIn("Weekly re-scans and email alerts", page)
        r = self.client.post("/settings/alerts", data={"weekly": "1", "mail_host": "smtp.example.com",
                                                       "mail_port": "587", "mail_to": "not-an-email"})
        self.assertIn("error=email", r.headers["Location"])
        r = self.client.post("/settings/alerts/test")
        self.assertFalse(r.get_json()["ok"])
        with self.conn() as conn:
            monitor.record(conn, self.vid, [{"kind": "renewal_soon", "key": "k3",
                                             "text": "Renewal is due on %(date)s, in %(n)s days.",
                                             "params": {"date": "2027-01-10", "n": 17}}])
        page = self.client.get(f"/vendors/{self.vid}/monitoring").get_data(as_text=True)
        self.assertIn("Renewal is due on 2027-01-10, in 17 days.", page)
        self.assertIn("Every 7 days, while the app is open", page)
        page = self.client.get(f"/vendors/{self.vid}/monitoring", headers={"Accept-Language": "fr"}).get_data(as_text=True)
        self.assertEqual(r.status_code, 200)

    def test_scheduler_never_starts_in_tests(self):
        self.assertIsNone(monitor.start(self.app, lambda row: None, "http://x"))


if __name__ == "__main__":
    unittest.main()
