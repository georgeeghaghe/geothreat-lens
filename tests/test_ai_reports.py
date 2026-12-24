"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_ai_reports.py: evidence pack, anti-hallucination checker, AI reports (AI mocked)
"""

import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from ai import checker, evidence, reports

PACK = {"domain": "acme.example", "facts": [
    {"id": "E1", "group": "vendor", "text": "Vendor domain acme.example, sector Retail. Last scan on 2026-12-11."},
    {"id": "E2", "group": "score", "text": "Overall business risk score 69 out of 100 (level medium)."},
    {"id": "E3", "group": "finding", "text": "Finding (high severity): RDP (3389) open on vpn.acme.example (203.0.113.20)."},
    {"id": "E4", "group": "finding", "text": "Finding (high severity): CVE-2021-44228 (CVSS 10.0) actively exploited."},
    {"id": "E5", "group": "breach", "text": "Breach 'Acme' happened on 2025-03-14, 184000 accounts, data exposed: Passwords."},
], "fixes": [{"id": "F1", "key": "remote_desktop", "text": "Close or restrict remote desktop. Steps: put it behind a VPN."}]}
INDEX = evidence.by_id(PACK)


def ok(text, cites):
    return checker.check_statement(text, cites, INDEX, "acme.example")


class EvidenceTests(unittest.TestCase):
    def test_pack_has_specific_details(self):
        v = {"domain": "acme.example", "sector": "Retail", "crown_jewels": ["PII"], "overall": 80, "level": "high",
             "dimensions": {}, "drivers": [], "last_scan": "2026-12-14"}
        dims = {
            "cves": {"evidence": {"cves": [{"id": "CVE-2021-44228", "cvss": 10.0, "severity": "CRITICAL",
                                            "published": "2021-12-10", "description": "Apache Log4j2 JNDI features...",
                                            "kev": True, "kev_added": "2021-12-10", "kev_action": "Apply updates"}]}},
            "credentials": {"evidence": {"employees": 46, "users": 24,
                                         "employee_login_hosts": [{"host": "moodle3.acme.example", "count": 32}]}},
            "surface": {"evidence": {"hosts": [{"host": "vpn-test.acme.example", "ips": ["203.0.113.9"],
                                                "sensitive": ["vpn", "test"]}]}},
        }
        text = evidence.as_text(evidence.build(v, dims, []))
        self.assertIn("Apache Log4j2", text)
        self.assertIn("CISA list of actively exploited", text)
        self.assertIn("moodle3.acme.example (32)", text)
        self.assertIn("never collected", text)
        self.assertIn("vpn-test.acme.example looks non-public", text)


class CheckerTests(unittest.TestCase):
    def test_grounded_statements_pass(self):
        self.assertEqual(ok("RDP on port 3389 is open on vpn.acme.example (203.0.113.20).", ["E3"]), [])
        self.assertEqual(ok("CVE-2021-44228 scores 10.0 and is exploited.", ["E4"]), [])
        self.assertEqual(ok("The 2025-03-14 breach exposed 184,000 accounts.", ["E5"]), [])
        self.assertEqual(ok("La fuite a exposé 184 000 comptes.", ["E5"]), [])        # French spacing
        self.assertEqual(ok("acme.example scores 69 out of 100.", ["E2"]), [])          # own domain allowed
        self.assertEqual(ok("Fix these 3 issues first.", ["F1"]), [])                   # small numbers allowed

    def test_no_citation_is_rejected(self):
        self.assertEqual(ok("RDP is open.", []), ["no evidence cited"])
        self.assertTrue(ok("RDP is open.", ["E99"]))

    def test_invented_facts_are_rejected(self):
        self.assertTrue(any("CVE-2024-9999" in p for p in ok("Also vulnerable to CVE-2024-9999.", ["E4"])))
        self.assertTrue(any("admin.acme.example" in p for p in ok("admin.acme.example is exposed.", ["E3"])))
        self.assertTrue(any("198.51.100.7" in p for p in ok("Host 198.51.100.7 is open.", ["E3"])))
        self.assertTrue(any("number 30" in p for p in ok("Fix within 30 days.", ["F1"])))
        self.assertTrue(any("number 2,000,000" in p or "2e+06" in p or "2000000" in p
                            for p in ok("2,000,000 accounts leaked.", ["E5"])))

    def test_fact_must_be_in_the_cited_evidence(self):
        # the CVE exists in the pack, but not in the fact that was cited
        self.assertTrue(ok("CVE-2021-44228 is on vpn.acme.example.", ["E3"]))

    def test_check_report_keeps_only_grounded(self):
        rep = {"technical": [{"text": "RDP (3389) is open.", "cites": ["E3"]},
                             {"text": "CVE-2023-1111 is present.", "cites": ["E4"]}],
               "executive": "not a list"}
        clean, problems, stats = checker.check_report(rep, INDEX, "acme.example", ["technical", "executive"])
        self.assertEqual(len(clean["technical"]), 1)
        self.assertEqual(stats, {"statements": 2, "verified": 1, "removed": 1})
        self.assertTrue(any("executive" in p for p in problems))


def answer(**sections):
    base = {"technical": [{"fix": "F1", "text": "RDP (3389) is open on vpn.acme.example.", "cites": ["E3"]}],
            "executive": [{"text": "Risk is 69 out of 100.", "cites": ["E2"]}],
            "scenarios": [{"text": "An attacker logs in through remote desktop on vpn.acme.example.", "cites": ["E3", "F1"]}],
            "procurement": [{"text": "When will remote desktop be closed?", "cites": ["F1", "E3"]}],
            "remediation": [{"text": "Close or restrict remote desktop.", "cites": ["F1"]}]}
    base.update(sections)
    return "```json\n" + json.dumps(base) + "\n```"


V = {"id": 1, "domain": "acme.example", "overall": 69}
import fixes

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet
CARDS = [{**fixes.get("remote_desktop"), "findings": [{"label": "RDP (3389) open", "severity": "high"}]}]
CFG = {"provider": "openai", "model": "m", "api_key": "sk-test-12345678"}


def gettext(s, **kw):
    return s % kw if kw else s


class GenerateTests(unittest.TestCase):
    def run_ai(self, *answers):
        with patch("ai.providers.complete", side_effect=list(answers)) as call:
            result = reports.generate(CFG, PACK, CARDS, V, "en", gettext)
        return result, call

    def test_clean_answer_first_time(self):
        r, call = self.run_ai(answer())
        self.assertEqual(call.call_count, 1)
        self.assertEqual(set(r["sources"].values()), {"ai"})
        self.assertEqual(r["stats"]["removed"], 0)

    def test_invented_cve_triggers_one_retry_with_feedback(self):
        bad = answer(technical=[{"fix": "F1", "text": "CVE-2024-9999 is critical.", "cites": ["E4"]}])
        r, call = self.run_ai(bad, answer())
        self.assertEqual(call.call_count, 2)
        self.assertIn("CVE-2024-9999", call.call_args_list[1][0][2])     # problems sent back to the AI
        self.assertEqual(r["sources"]["technical"], "ai")
        self.assertNotIn("CVE-2024-9999", json.dumps(r["sections"]))

    def test_still_wrong_after_retry_falls_back_to_builtin(self):
        bad = answer(technical=[{"text": "CVE-2024-9999 is critical.", "cites": ["E4"]}])
        r, call = self.run_ai(bad, bad)
        self.assertEqual(call.call_count, 2)
        self.assertEqual(r["sources"]["technical"], "builtin")
        self.assertEqual(r["sources"]["executive"], "ai")
        self.assertNotIn("CVE-2024-9999", json.dumps(r["sections"]))

    def test_not_json_then_good(self):
        r, call = self.run_ai("Sure! Here is your report.", answer())
        self.assertEqual(call.call_count, 2)
        self.assertEqual(r["sources"]["remediation"], "ai")

    def test_provider_error_keeps_builtin(self):
        from ai.providers import AIError
        with patch("ai.providers.complete", side_effect=AIError("The API key was refused.")):
            r = reports.generate(CFG, PACK, CARDS, V, "en", gettext)
        self.assertEqual(set(r["sources"].values()), {"builtin"})
        self.assertEqual(r["error"], "The API key was refused.")


class ReportPageTests(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.patch = patch("collectors.breach_watch.refresh_in_background")
        self.patch.start()
        from app import create_app
        self.app = create_app()
        self.c = self.app.test_client()
        from collectors.common import result
        from db import repository as repo
        with repo.connect(self.db) as conn:
            self.vid = repo.upsert_vendor(conn, "acme.example", "Retail", ["PII"], None)
            sid = repo.create_scan(conn, self.vid)
            ev = {"hosts": [{"ip": "203.0.113.20", "names": ["vpn.acme.example"], "ports": [3389],
                             "risky": [{"port": 3389, "service": "RDP", "points": 40}]}]}
            repo.save_finding(conn, sid, result("shodan", "ports", 40, "RDP exposed", ev))
            repo.finish_scan(conn, sid)

    def tearDown(self):
        self.patch.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def test_builtin_report_without_ai(self):
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("Built-in report", page)
        self.assertIn("Set up AI in Settings", page)
        self.assertIn('href="#ev-E', page)

    def test_generate_with_mocked_ai(self):
        self.c.post("/settings", data={"provider": "openai", "model": "m", "api_key": "sk-test-12345678"})
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("Generate with AI", page)
        pack_holder = {}

        def fake(cfg, system, user, max_tokens=4000):
            pack_holder["user"] = user
            fid = next(line.split(":")[0] for line in user.splitlines() if line.startswith("E") and "Port 3389" in line)
            return json.dumps({"technical": [{"fix": "F1", "text": "RDP is exposed on vpn.acme.example.", "cites": [fid]}],
                               "executive": [{"text": "This vendor exposes remote desktop.", "cites": [fid]}],
                               "scenarios": [{"text": "An attacker could log in remotely.", "cites": ["F1"]}],
                               "procurement": [{"text": "When will remote desktop be closed?", "cites": ["F1"]}],
                               "remediation": [{"text": "Close or restrict remote desktop.", "cites": ["F1"]}]})
        with patch("ai.providers.complete", side_effect=fake):
            self.c.post(f"/vendors/{self.vid}/reports/generate")
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("AI · verified", page)
        self.assertIn("RDP is exposed on vpn.acme.example.", page)
        self.assertIn("5 of 5 statements verified", page)
        self.assertNotIn("sk-test", pack_holder["user"])            # the key never goes into the prompt


if __name__ == "__main__":
    unittest.main()


class FindingCardTests(unittest.TestCase):
    def test_cards_join_evidence_attack_and_explanation(self):
        pack = {"domain": "acme.example", "facts": [
            {"id": "E1", "group": "finding", "text": "Port 3389 (RDP) is open on vpn.acme.example.", "fix": "remote_desktop"},
            {"id": "E2", "group": "check", "text": "Check (clean): No expired certificates.", "fix": None}],
            "fixes": [{"id": "F1", "key": "remote_desktop", "text": "..."}]}
        report = {"sections": {"technical": [{"fix": "F1", "text": "Explained.", "cites": ["E1"]}]}}
        cards = reports.finding_cards(pack, CARDS, report)
        self.assertEqual(cards[0]["severity"], "high")
        self.assertEqual([f["id"] for f in cards[0]["facts"]], ["E1"])
        self.assertIn("T1133", [a["id"] for a in cards[0]["attack"]])
        self.assertTrue(cards[0]["attack"][0]["url"].startswith("https://attack.mitre.org/techniques/"))
        self.assertEqual(cards[0]["explanations"][0]["text"], "Explained.")


class ChecksTests(unittest.TestCase):
    def test_clean_issue_and_not_checked_are_distinct(self):
        import checks
        from datetime import date
        dims = {
            "tls": {"score": 10, "evidence": {"endpoints": [
                {"ip": "203.0.113.20", "weak_protocols": [], "certificate": {"trusted": True, "expires": "2027-06-01"}},
                {"ip": "2001:db8::1", "weak_protocols": [], "certificate": {"trusted": False, "expires": "2027-03-01"}}]}},
            "surface": {"score": None, "evidence": {"hosts": [{"host": "www.acme.example", "cert_expired": False, "sensitive": []}]}},
            "cves": {"score": None, "error": "NVD down", "evidence": {}},
        }
        out = {c["key"]: c for c in checks.run(dims, date(2026, 12, 14))}
        self.assertEqual(out["cert_main"]["status"], "clean")
        self.assertEqual(out["cert_main"]["params"]["date"], "2027-06-01")
        self.assertEqual(out["cert_trust"]["status"], "issue")
        self.assertEqual(out["cert_expired"]["status"], "clean")
        self.assertEqual(out["cves"]["status"], "not_checked")
        self.assertEqual(out["ports"]["status"], "not_checked")
