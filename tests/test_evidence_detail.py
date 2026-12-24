"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_evidence_detail.py: exact certificates per host, stolen-login evidence and account checks
"""

import datetime as dt
import json
import os
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import changes
import checks
import fixes
from collectors import certs, infostealers

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


def make_der(cn, sans, days):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0xABCDEF).not_valid_before(now - dt.timedelta(days=30))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


ROWS = [
    {"host": "acme.example", "status": "valid", "ip": "203.0.113.1",
     "cert": {"subject": "acme.example", "issuer": "R11", "serial": "AA", "sha256": "F" * 64, "valid_to": "2027-05-01"}},
    {"host": "old.acme.example", "status": "expired", "ip": "203.0.113.2",
     "cert": {"subject": "old.acme.example", "issuer": "R3", "serial": "BB12", "sha256": "E" * 64,
              "valid_from": "2023-01-01", "valid_to": "2024-01-01"}},
    {"host": "shop.acme.example", "status": "name_mismatch", "ip": "203.0.113.3",
     "cert": {"subject": "preview.hosting.example", "issuer": "R11", "serial": "CC", "sha256": "D" * 64,
              "valid_to": "2027-02-01"}},
    {"host": "dead.acme.example", "status": "no_https", "ip": None, "cert": None},
]


class CertTests(unittest.TestCase):
    def test_decode_gives_serial_fingerprint_and_names(self):
        c = certs._decode(make_der("acme.example", ["acme.example", "*.acme.example"], 90))
        self.assertEqual(c["serial"], "ABCDEF")
        self.assertEqual(len(c["sha256"]), 64)
        self.assertIn("*.acme.example", c["names"])
        self.assertTrue(c["crtsh"].startswith("https://crt.sh/?q="))

    def test_name_matching_with_wildcards(self):
        self.assertTrue(certs.name_matches("www.acme.example", ["*.acme.example"]))
        self.assertFalse(certs.name_matches("a.b.acme.example", ["*.acme.example"]))
        self.assertFalse(certs.name_matches("shop.acme.example", ["preview.hosting.example"]))

    def test_collect_lists_every_host(self):
        with patch("collectors.certs.check_host", side_effect=lambda h: {"host": h, "status": "valid", "cert": {}}):
            r = certs.collect("acme.example", [{"host": "www.acme.example"}, {"host": "acme.example"}])
        self.assertEqual([x["host"] for x in r["raw"]["hosts"]], ["acme.example", "www.acme.example"])
        self.assertIn("valid certificate", r["finding"])

    def test_checks_name_exact_hosts_and_clean_ones(self):
        out = checks.run({"certs": {"score": None, "evidence": {"hosts": ROWS}}})
        text = {c["key"]: c for c in out}
        self.assertEqual(text["cert_host_expired"]["params"]["list"], "old.acme.example")
        self.assertEqual(text["cert_host_name_mismatch"]["params"]["list"], "shop.acme.example")
        self.assertEqual(text["cert_hosts"]["status"], "issue")
        self.assertEqual(text["cert_hosts"]["params"], {"ok": 1, "n": 3})

    def test_problem_certificates_become_findings_with_serial(self):
        found = changes.extract({"certs": {"score": None, "evidence": {"hosts": ROWS}}})
        self.assertIn("cert-host|old.acme.example", found)
        self.assertIn("serial BB12", found["cert-host|old.acme.example"]["label"])
        self.assertNotIn("cert-host|acme.example", found)
        self.assertEqual(fixes.fix_key(found["cert-host|old.acme.example"]), "cert_expired")
        self.assertEqual(fixes.fix_key(found["cert-host|shop.acme.example"]), "cert_untrusted")


class LoginEvidenceTests(unittest.TestCase):
    def test_domain_lookup_keeps_time_fingerprint_and_link(self):
        resp = MagicMock(status_code=200, content=b'{"employees": 3, "users": 1}')
        resp.json.return_value = {"employees": 3, "users": 1}
        session = MagicMock()
        session.get.return_value = resp
        raw = infostealers.collect("acme.example", session=session)["raw"]
        self.assertIn("UTC", raw["queried_at"])
        self.assertEqual(len(raw["snapshot_sha256"]), 64)
        self.assertEqual(raw["verify_url"], "https://www.hudsonrock.com/search?domain=acme.example")

    def test_email_check_masks_and_filters(self):
        resp = MagicMock(content=b"{}")
        resp.json.return_value = {"stealers": [{"date_compromised": "2025-03-02T10:00:00.000Z",
                                                "operating_system": "Windows 10", "computer_name": "JOHN-PC",
                                                "ip": "198.51.100.4", "malware_path": "C:\\\\Users\\\\john\\\\x.exe"}]}
        session = MagicMock()
        session.get.return_value = resp
        rows = infostealers.check_emails(["john.smith@acme.example", "x@other.com"], "acme.example",
                                         session=session, pause=0)
        self.assertEqual(rows[0]["email"], "j***@acme.example")
        self.assertEqual(rows[0]["status"], "found")
        self.assertEqual(rows[0]["infections"][0]["date_compromised"], "2025-03-02")
        dump = json.dumps(rows)
        for secret in ("JOHN-PC", "198.51.100.4", "john.smith", "x.exe"):
            self.assertNotIn(secret, dump)
        self.assertIn("skipped", rows[1]["message"])
        self.assertEqual(session.get.call_count, 1)          # the other domain is never sent


class VerifyRouteTests(unittest.TestCase):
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
            repo.save_finding(conn, sid, result("certs", "certs", None, "x", {"hosts": ROWS, "checked_at": "now"}))
            repo.save_finding(conn, sid, result("hibp", "breach", 0, "No breaches", {"breaches": []}))
            repo.finish_scan(conn, sid)

    def tearDown(self):
        self.patch.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def test_reports_page_shows_certificate_table(self):
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("Certificates by host", page)
        self.assertIn("old.acme.example", page)
        self.assertIn("BB12", page)
        self.assertIn("Wrong name", page)

    def test_each_audience_gets_its_own_report(self):
        get = lambda a: self.c.get(f"/vendors/{self.vid}/report/{a}/print").get_data(as_text=True)
        exe, tech, proc = get("executive"), get("technical"), get("procurement")
        for page in (exe, tech, proc):
            for text in ("Created by", "George Eghaghe", "issues need action"):
                self.assertIn(text, page)
            self.assertNotIn("gtl-watermark", page)          # professional documents: no background logo
        self.assertIn("Executive Summary Report", exe)
        self.assertIn("Technical Report", tech)
        self.assertIn("Procurement Report", proc)
        self.assertIn("How the score is built", exe)
        self.assertIn("Why this matters for compliance", exe)
        self.assertNotIn("Evidence appendix", exe)
        self.assertIn("Certificates by host", tech)
        self.assertIn("BB12", tech)
        self.assertIn("Evidence appendix", tech)
        self.assertNotIn("How the score is built", tech)
        self.assertIn("Requirements before signing or renewing", proc)
        self.assertIn("Standard security terms", proc)
        self.assertNotIn("Evidence appendix", proc)
        self.assertEqual(self.c.get(f"/vendors/{self.vid}/report/everything/print").status_code, 404)

    def test_account_check_needs_authorisation(self):
        with patch("collectors.infostealers.check_emails") as chk:
            self.c.post(f"/vendors/{self.vid}/logins/verify", data={"emails": "a@acme.example"})
            chk.assert_not_called()
            chk.return_value = [{"email": "a***@acme.example", "status": "not_found", "infections": [], "message": ""}]
            self.c.post(f"/vendors/{self.vid}/logins/verify", data={"emails": "a@acme.example", "authorised": "1"})
            chk.assert_called_once()
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("a***@acme.example", page)
        self.assertNotIn("a@acme.example", page.replace("name@acme.example", ""))


if __name__ == "__main__":
    unittest.main()
