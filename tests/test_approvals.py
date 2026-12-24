"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_approvals.py: conditional vendor approval, review triggers and auto-met conditions
"""

import os
import tempfile
import time
import unittest
from datetime import date
from unittest.mock import patch

import approvals
from collectors.common import result

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet

TODAY = date(2026, 12, 11)
RDP_FP = "port|203.0.113.20|3389"

PILOT = {"data_class": "test", "environment": "pilot", "access": "read", "users": 5}


def approval(**kw):
    base = {"decision": "conditional", "score_at_decision": 50, "criticals": [], "renewal_date": None, **PILOT}
    return {**base, **kw}


def cond(status="open", due="2027-01-15", fp=None):
    return {"id": 1, "text": "Close RDP", "due_date": due, "status": status, "fingerprint": fp}


def ports_dims(open_ports):
    return {"ports": {"score": 40 if 3389 in open_ports else 0, "error": None, "evidence": {"hosts": [
        {"ip": "203.0.113.20", "names": ["vpn.acme.example"], "ports": open_ports,
         "risky": [{"port": 3389, "service": "RDP", "points": 40}] if 3389 in open_ports else []}]}}}


class LogicTests(unittest.TestCase):
    def test_no_decision(self):
        self.assertEqual(approvals.evaluate(None, [], None, {"overall": 40})["status"], "none")

    def test_conditional_with_open_condition(self):
        st = approvals.evaluate(approval(), [cond()], PILOT, {"overall": 52, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "conditional")
        self.assertEqual(st["reasons"], [])

    def test_all_conditions_met_becomes_approved(self):
        st = approvals.evaluate(approval(), [cond("met")], PILOT, {"overall": 52, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "approved")

    def test_scope_change_needs_review(self):
        prod = {**PILOT, "data_class": "personal", "environment": "production"}
        st = approvals.evaluate(approval(), [cond("met")], prod, {"overall": 52, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "review")
        self.assertEqual(len(st["reasons"]), 2)

    def test_narrower_scope_is_fine(self):
        self.assertEqual(approvals.scope_exceeds({**PILOT, "access": "none", "users": 2}, approval()), [])

    def test_more_users_needs_review(self):
        self.assertTrue(approvals.scope_exceeds({**PILOT, "users": 50}, approval()))

    def test_score_rise_needs_review(self):
        st = approvals.evaluate(approval(), [], PILOT, {"overall": 61, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "review")

    def test_small_rise_is_fine(self):
        st = approvals.evaluate(approval(decision="approved"), [], PILOT, {"overall": 60, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "approved")

    def test_new_critical_driver_needs_review(self):
        d = {"floor": 85, "dimension": "cves", "reason": "Exploited %(id)s", "params": {"id": "CVE-1"}}
        st = approvals.evaluate(approval(decision="approved"), [], PILOT, {"overall": 52, "drivers": [d]}, TODAY)
        self.assertEqual(st["status"], "review")
        known = approval(decision="approved", criticals=approvals.critical_keys([d]))
        st = approvals.evaluate(known, [], PILOT, {"overall": 52, "drivers": [d]}, TODAY)
        self.assertEqual(st["status"], "approved")

    def test_overdue_condition_needs_review(self):
        st = approvals.evaluate(approval(), [cond(due="2026-12-01")], PILOT, {"overall": 50, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "review")
        self.assertEqual(st["overdue"], 1)

    def test_renewal(self):
        st = approvals.evaluate(approval(decision="approved", renewal_date="2026-12-11"), [], PILOT,
                                {"overall": 50, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "review")
        st = approvals.evaluate(approval(decision="approved", renewal_date="2026-12-31"), [], PILOT,
                                {"overall": 50, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "approved")
        self.assertEqual(len(st["notes"]), 1)

    def test_rejected_stays_rejected(self):
        st = approvals.evaluate(approval(decision="rejected"), [], PILOT, {"overall": 90, "drivers": []}, TODAY)
        self.assertEqual(st["status"], "rejected")

    def test_auto_met_only_when_source_ran(self):
        c = [cond(fp=RDP_FP)]
        self.assertEqual(approvals.auto_met(c, ports_dims([3389, 443])), [])
        self.assertEqual(len(approvals.auto_met(c, ports_dims([443]))), 1)
        failed = {"ports": {"score": None, "error": "Shodan down", "evidence": {}}}
        self.assertEqual(approvals.auto_met(c, failed), [])


class FlowTests(unittest.TestCase):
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
        self.vid = self.scan([3389, 443])

    def tearDown(self):
        self.patch.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def scan(self, open_ports):
        from db import repository as repo
        with repo.connect(self.db) as conn:
            vid = repo.upsert_vendor(conn, "acme.example", "Retail", ["PII"], None)
            sid = repo.create_scan(conn, vid)
            dims = ports_dims(open_ports)["ports"]
            repo.save_finding(conn, sid, result("shodan", "ports", dims["score"], "ports", dims["evidence"]))
            repo.save_finding(conn, sid, result("hibp", "breach", 10, "1 breach", {"breach_count": 0}))
            repo.finish_scan(conn, sid)
        return vid

    def test_decide_then_auto_met_then_scope_review(self):
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("No decision yet", page)
        self.assertIn(RDP_FP, page)

        self.client.post(f"/vendors/{self.vid}/approval/decide", data={
            "data_class": "test", "environment": "pilot", "access": "read", "users": "5",
            "decision": "conditional", "rationale": "Pilot only", "decided_by": "G. Eghaghe",
            "cond_text": ["Close RDP"], "cond_due": ["2099-01-15"], "cond_fp": [RDP_FP]})
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("Approved with conditions", page)
        self.assertIn("Close RDP", page)

        time.sleep(1.1)                      # next scan gets a later timestamp
        self.scan([443])                     # RDP no longer observed
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("Met automatically", page)

        audit = self.client.get(f"/vendors/{self.vid}/approval/audit").get_data(as_text=True)
        self.assertIn("Fixed (1)", audit)
        self.assertIn("RDP (3389) open on vpn.acme.example", audit)
        self.assertIn("G. Eghaghe", audit)
        data = self.client.get(f"/vendors/{self.vid}/export.json").get_json()
        self.assertEqual(data["approval"]["decision"]["decided_by"], "G. Eghaghe")
        self.assertEqual(data["approval"]["conditions"][0]["status"], "met")

        self.client.post(f"/vendors/{self.vid}/approval/scope", data={
            "data_class": "payment", "environment": "production", "access": "read", "users": "5"})
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("Needs review", page)
        self.assertIn("Needs review", self.client.get("/vendors").get_data(as_text=True))

    def test_conditional_needs_a_condition(self):
        r = self.client.post(f"/vendors/{self.vid}/approval/decide", data={
            "data_class": "test", "environment": "pilot", "access": "read",
            "decision": "conditional", "rationale": "x", "decided_by": "G"})
        self.assertIn("error=conditions", r.headers["Location"])

    def test_bad_scope_rejected(self):
        r = self.client.post(f"/vendors/{self.vid}/approval/scope", data={
            "data_class": "everything", "environment": "pilot", "access": "read"})
        self.assertIn("error=scope", r.headers["Location"])

    def test_notes_and_manual_condition(self):
        self.client.post(f"/vendors/{self.vid}/approval/notes",
                         data={"note": "Vendor will close RDP Friday", "fp": RDP_FP, "author": "G"})
        self.client.post(f"/vendors/{self.vid}/approval/decide", data={
            "data_class": "test", "environment": "pilot", "access": "read",
            "decision": "conditional", "rationale": "Pilot", "decided_by": "G",
            "cond_text": ["Send MFA policy"], "cond_due": [""], "cond_fp": [""]})
        import re
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("Vendor will close RDP Friday", page)
        cid = re.search(r"/approval/conditions/(\d+)", page).group(1)
        self.client.post(f"/vendors/{self.vid}/approval/conditions/{cid}", data={"status": "met", "note": "Policy received"})
        page = self.client.get(f"/vendors/{self.vid}/approval").get_data(as_text=True)
        self.assertIn("Policy received", page)
        self.assertIn(">Approved<", page)


if __name__ == "__main__":
    unittest.main()
