"""Tests for collectors/posture.py (email, website, DNS settings) and proof.py (confidence, verify)."""

import os
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import changes
import checks
import fixes
import proof
from collectors import posture
from collectors.common import result

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


def fake_dns(records, ad=False):
    def lookup(name, rtype):
        return {"answers": records.get((name, rtype), []), "ad": ad, "status": 0}
    return lookup


class EmailTest(unittest.TestCase):
    def run_email(self, records):
        with patch.object(posture, "dns", fake_dns(records)):
            return {i["id"]: i for i in posture.check_email("acme.example")}

    def test_missing_spf_and_dmarc(self):
        got = self.run_email({})
        self.assertEqual(got["spf"]["status"], "issue")
        self.assertEqual(got["spf"]["severity"], "high")
        self.assertEqual(got["dmarc"]["status"], "issue")
        self.assertEqual(got["dkim"]["status"], "unknown")        # never claimed missing
        self.assertIn("nslookup -type=TXT acme.example", got["spf"]["command"])
        self.assertIn("dns.google/query?name=_dmarc.acme.example", got["dmarc"]["link"])

    def test_good_records(self):
        got = self.run_email({
            ("acme.example", "TXT"): ['"v=spf1 include:_spf.google.com " "-all"', '"google-site-verification=x"'],
            ("_dmarc.acme.example", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:d@acme.example"'],
            ("google._domainkey.acme.example", "TXT"): ['"v=DKIM1; k=rsa; p=MIIB"'],
        })
        self.assertEqual(got["spf"]["status"], "ok")
        self.assertIn("-all", got["spf"]["observed"])          # split TXT strings joined
        self.assertEqual(got["dmarc"]["status"], "ok")
        self.assertEqual(got["dkim"]["status"], "ok")
        self.assertIn("google", got["dkim"]["observed"])

    def test_weak_records(self):
        got = self.run_email({("acme.example", "TXT"): ['"v=spf1 +all"'],
                              ("_dmarc.acme.example", "TXT"): ['"v=DMARC1; p=none"']})
        self.assertEqual(got["spf"]["status"], "issue")
        self.assertIn("+all", got["spf"]["observed"])
        self.assertIn("p=none", got["dmarc"]["observed"])

    def test_two_spf_records_fail(self):
        got = self.run_email({("acme.example", "TXT"): ['"v=spf1 -all"', '"v=spf1 include:x ~all"']})
        self.assertEqual(got["spf"]["status"], "issue")
        self.assertIn("only one is allowed", got["spf"]["observed"])


class HeadersTest(unittest.TestCase):
    def run_headers(self, headers, status=200):
        with patch.object(posture, "https_get", lambda host, path="/": (status, headers, "")):
            items, page = posture.check_headers("acme.example")
        return {i["id"]: i for i in items}, page

    def test_all_missing(self):
        got, page = self.run_headers({"server": "nginx"})
        for k in ("hsts", "csp", "clickjacking", "nosniff"):
            self.assertEqual(got[k]["status"], "issue", k)
        self.assertEqual(got["hsts"]["command"], "curl -sI https://acme.example/")
        self.assertEqual(page["headers"], {"server": "nginx"})

    def test_all_present(self):
        got, _ = self.run_headers({"strict-transport-security": "max-age=31536000; includeSubDomains",
                                   "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                                   "x-content-type-options": "nosniff"})
        self.assertTrue(all(i["status"] == "ok" for i in got.values()))

    def test_short_hsts(self):
        got, _ = self.run_headers({"strict-transport-security": "max-age=300"})
        self.assertEqual(got["hsts"]["status"], "issue")
        self.assertIn("under 180 days", got["hsts"]["observed"])

    def test_redirect_to_other_domain_not_followed(self):
        calls = []

        def get(host, path="/"):
            calls.append(host)
            return 301, {"location": "https://evil.example/"}, ""
        with patch.object(posture, "https_get", get):
            url, status, _h, _b = posture.fetch_page("acme.example")
        self.assertEqual(calls, ["acme.example"])
        self.assertEqual(status, 301)

    def test_redirect_to_www_followed(self):
        answers = {"acme.example": (301, {"location": "https://www.acme.example/home"}, ""),
                   "www.acme.example": (200, {"strict-transport-security": "max-age=31536000"}, "")}
        with patch.object(posture, "https_get", lambda host, path="/": answers[host]):
            url, status, h, _b = posture.fetch_page("acme.example")
        self.assertEqual(url, "https://www.acme.example/home")
        self.assertEqual(status, 200)


class DnssecAndSecurityTxtTest(unittest.TestCase):
    def test_dnssec(self):
        with patch.object(posture, "dns", fake_dns({})):
            self.assertEqual(posture.check_dnssec("acme.example")[0]["status"], "issue")
        with patch.object(posture, "dns", fake_dns({("acme.example", "DS"): ["2371 13 2 ABCD"]}, ad=True)):
            self.assertEqual(posture.check_dnssec("acme.example")[0]["status"], "ok")

    def test_security_txt(self):
        good = "Contact: mailto:security@acme.example\nExpires: 2099-01-01T00:00:00Z\n"
        with patch.object(posture, "fetch_page", lambda d, p="/": ("u", 200, {"content-type": "text/plain"}, good)):
            self.assertEqual(posture.check_security_txt("acme.example")[0]["status"], "ok")
        html = "<html>Not found</html>"
        with patch.object(posture, "fetch_page", lambda d, p="/": ("u", 200, {"content-type": "text/html"}, html)):
            self.assertEqual(posture.check_security_txt("acme.example")[0]["status"], "issue")
        old = "Contact: mailto:s@acme.example\nExpires: 2020-01-01T00:00:00Z\n"
        with patch.object(posture, "fetch_page", lambda d, p="/": ("u", 200, {"content-type": "text/plain"}, old)):
            got = posture.check_security_txt("acme.example", today=datetime(2026, 12, 20, tzinfo=timezone.utc))[0]
        self.assertIn("expired", got["observed"])

    def test_one_group_failing_keeps_the_others(self):
        def broken(name, rtype):
            raise RuntimeError("DNS lookup failed")
        with patch.object(posture, "dns", broken), \
             patch.object(posture, "https_get", lambda h, p="/": (200, {"x-content-type-options": "nosniff"},
                                                                   "Contact: mailto:a@b.c")):
            res = posture.collect("acme.example")
        self.assertIsNone(res["error"])
        self.assertIn("email", res["raw"]["errors"])
        ids = {c["id"] for c in res["raw"]["checks"]}
        self.assertIn("hsts", ids)
        self.assertIn("security_txt", ids)


POSTURE_DIMS = {"posture": {"score": None, "error": None, "checked_at": "2026-12-20 12:00 UTC", "evidence": {
    "checked_at": "2026-12-20 12:05 UTC",
    "checks": [
        {"id": "spf", "status": "issue", "observed": "No SPF record", "command": "nslookup -type=TXT acme.example",
         "link": "https://dns.google/query?name=acme.example&rr_type=TXT", "severity": "high"},
        {"id": "dmarc", "status": "ok", "observed": "DMARC p=reject", "command": "x", "link": None},
        {"id": "hsts", "status": "issue", "observed": "No Strict-Transport-Security header",
         "command": "curl -sI https://acme.example/", "link": None, "severity": "medium"},
        {"id": "csp", "status": "issue", "observed": "No Content-Security-Policy header", "command": "c", "severity": "low"},
        {"id": "clickjacking", "status": "ok", "observed": "X-Frame-Options: DENY", "command": "c"},
        {"id": "nosniff", "status": "ok", "observed": "nosniff", "command": "c"},
        {"id": "dnssec", "status": "ok", "observed": "signed", "command": "c"},
        {"id": "security_txt", "status": "issue", "observed": "No valid security.txt (HTTP 404)", "command": "c",
         "severity": "low"},
        {"id": "dkim", "status": "unknown", "observed": "not found", "command": None},
    ]}}}


class IntegrationTest(unittest.TestCase):
    def test_findings_fixes_and_checks(self):
        found = changes.extract(POSTURE_DIMS)
        self.assertIn("posture|spf", found)
        self.assertNotIn("posture|dmarc", found)                 # ok items are not findings
        cards = {c["key"]: c for c in fixes.recommend(POSTURE_DIMS, "acme.example")}
        self.assertEqual(set(cards), {"email_spoofing", "hsts", "web_headers", "security_txt"})
        self.assertEqual(cards["email_spoofing"]["attack"][0][0], "T1566")
        spf = cards["email_spoofing"]["findings"][0]["proof"]
        self.assertEqual(spf["confidence"], "confirmed")
        self.assertEqual(spf["checked_at"], "2026-12-20 12:05 UTC")
        self.assertEqual(spf["command"], "nslookup -type=TXT acme.example")
        res = {c["key"]: c for c in checks.run(POSTURE_DIMS)}
        self.assertEqual(res["email_spoofing"]["status"], "issue")
        self.assertEqual(res["dnssec"]["status"], "clean")
        self.assertEqual(res["web_headers"]["params"]["list"], "Content-Security-Policy")
        self.assertNotIn("dkim", res)                              # unknown is never shown as missing

    def test_posture_counts_as_ran_for_what_changed(self):
        self.assertIn("posture", changes.ran(POSTURE_DIMS))

    def test_confidence_per_kind(self):
        dims = {"ports": {"checked_at": "2026-12-20 10:00 UTC"}, "certs": {"evidence": {
            "checked_at": "2026-12-20 10:01 UTC",
            "hosts": [{"host": "old.acme.example", "cert": {"crtsh": "https://crt.sh/?q=AB"}}]}}}
        port = proof.for_finding({"kind": "port", "fp": "port|203.0.113.9|3389"}, dims)
        self.assertEqual(port["confidence"], "reported")
        self.assertIn("Test-NetConnection 203.0.113.9 -Port 3389", port["command"])
        self.assertEqual(port["checked_at"], "2026-12-20 10:00 UTC")
        cve = proof.for_finding({"kind": "cve", "fp": "cve|CVE-2024-1234", "value": "kev"}, dims)
        self.assertEqual(cve["confidence"], "possible")
        self.assertEqual(len(cve["links"]), 2)                    # NVD + CISA KEV
        cert = proof.for_finding({"kind": "cert-host", "fp": "cert-host|old.acme.example"}, dims)
        self.assertEqual(cert["confidence"], "confirmed")
        self.assertEqual(cert["links"][0]["url"], "https://crt.sh/?q=AB")
        self.assertIn("-servername old.acme.example", cert["command"])
        self.assertEqual(proof.for_finding({"kind": "weird", "fp": "weird|x"}, dims)["confidence"], "reported")
        self.assertEqual(proof.for_finding({"kind": "port", "fp": "broken"}, dims)["confidence"], "reported")

    def test_tally_and_summary(self):
        cards = fixes.recommend(POSTURE_DIMS, "acme.example")
        self.assertEqual(proof.tally(cards), {"confirmed": 4, "reported": 0, "possible": 0})
        self.assertEqual(checks.summary(checks.run(POSTURE_DIMS), [])["evidence"]["confirmed"], 0)


class PagesTest(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        from app import create_app
        from db import repository as repo
        with patch("collectors.breach_watch.refresh_in_background"):
            self.app = create_app()
        self.client = self.app.test_client()
        with repo.connect(self.db) as conn:
            vid = repo.upsert_vendor(conn, "acme.example", "Retail", ["PII"], None)
            sid = repo.create_scan(conn, vid)
            repo.save_finding(conn, sid, result("hibp", "breach", 0, "none", {"breaches": []}))
            repo.save_finding(conn, sid, result("posture", "posture", None, "3 settings missing",
                                                POSTURE_DIMS["posture"]["evidence"]))
            repo.finish_scan(conn, sid)
        self.vid = vid

    def tearDown(self):
        os.remove(self.db)

    def test_pages_show_confidence_and_verify(self):
        for url in (f"/vendors/{self.vid}", f"/vendors/{self.vid}/reports",
                    f"/vendors/{self.vid}/report/technical/print", f"/vendors/{self.vid}/report/executive/print"):
            r = self.client.get(url)
            self.assertEqual(r.status_code, 200, url)
            html = r.get_data(as_text=True)
            if "executive" not in url:
                self.assertIn("Verify it yourself", html, url)
                self.assertIn("nslookup -type=TXT acme.example", html, url)
            self.assertIn("confirmed", html.lower(), url)
        page = self.client.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("Evidence: 4 confirmed, 0 reported, 0 possible", page)
        self.assertIn("Email spoofing protection missing or weak", page)

    def test_json_export_has_proof(self):
        data = self.client.get(f"/vendors/{self.vid}/export.json").get_json()
        first = data["recommended_fixes"][0]["findings"][0]
        self.assertEqual(first["confidence"], "confirmed")
        self.assertIn("command", first)


if __name__ == "__main__":
    unittest.main()


class PostureScoreTest(unittest.TestCase):
    def test_weights_sum_to_one(self):
        import scoring
        self.assertAlmostEqual(sum(scoring.WEIGHTS.values()), 1.0)
        self.assertEqual(scoring.WEIGHTS["posture"], 0.10)

    def test_points(self):
        import scoring
        ev = POSTURE_DIMS["posture"]["evidence"]
        # no SPF 35 + no HSTS 15 + no CSP 5 + no security.txt 3
        self.assertEqual(scoring.posture_score(ev), 58)
        self.assertIsNone(scoring.posture_score({"checks": []}))
        self.assertIsNone(scoring.posture_score({"checks": [{"id": "dkim", "status": "unknown"}]}))
        clean = {"checks": [{"id": "spf", "status": "ok"}, {"id": "dmarc", "status": "ok"}]}
        self.assertEqual(scoring.posture_score(clean), 0)
        worst = {"checks": [{"id": k, "status": "issue", "severity": max(v, key=v.get)}
                            for k, v in scoring.POSTURE_POINTS.items()]}
        self.assertEqual(scoring.posture_score(worst), 100)

    def test_old_scans_with_unscored_posture_count(self):
        import scoring
        dims = {"breach": {"score": 0, "evidence": {"breaches": []}},
                "posture": {"score": None, "error": None, "evidence": POSTURE_DIMS["posture"]["evidence"]}}
        r = scoring.assess(dims, "Other", [])
        self.assertIn("posture", r["weights_used"])
        # (0 x .13 + 58 x .10) / .23 = 25.2
        self.assertEqual(r["technical"], 25.2)

    def test_failed_posture_not_counted(self):
        import scoring
        dims = {"breach": {"score": 20, "evidence": {}}, "posture": {"score": None, "error": "DNS failed", "evidence": {}}}
        self.assertNotIn("posture", scoring.assess(dims, "Other", [])["weights_used"])


class LiveCertificateWinsTest(unittest.TestCase):
    """Certificate logs keep replaced certificates; the live check shows what a host presents today."""

    def dims(self, live_status):
        return {"breach": {"score": 0, "evidence": {"breaches": []}},
                "surface": {"evidence": {"expired_certs": ["acme.example"],
                                         "hosts": [{"host": "acme.example", "ips": ["203.0.113.5"],
                                                    "cert_expired": True, "cert_expiry": "2026-10-26",
                                                    "sensitive": []}]}},
                "certs": {"evidence": {"hosts": [{"host": "acme.example", "status": live_status,
                                                  "cert": {"valid_to": "2027-03-01"}}]}}}

    def test_old_log_entry_does_not_raise_the_score(self):
        import scoring
        self.assertEqual(scoring.find_drivers(self.dims("valid")), [])

    def test_live_expired_still_raises_it(self):
        import scoring
        d = scoring.find_drivers(self.dims("expired"))
        self.assertEqual(d[0]["floor"], scoring.FLOOR_EXPIRED_SUBDOMAIN_CERT)
        self.assertEqual(d[0]["params"]["host"], "acme.example")

    def test_logs_used_when_live_check_missing(self):
        import scoring
        dims = self.dims("valid")
        del dims["certs"]
        self.assertEqual(len(scoring.find_drivers(dims)), 1)

    def test_surface_table_uses_live_status(self):
        from db.repository import build_surface
        d = self.dims("valid")
        rows = build_surface(d["surface"]["evidence"], {}, {}, {}, d["certs"]["evidence"])
        self.assertEqual(rows[0]["live_cert"]["status"], "valid")
        self.assertNotIn("expired certificate", rows[0]["reasons"])
        d = self.dims("name_mismatch")
        rows = build_surface(d["surface"]["evidence"], {}, {}, {}, d["certs"]["evidence"])
        self.assertIn("certificate for the wrong name", rows[0]["reasons"])


class PostureWhatChangedTest(unittest.TestCase):
    def scan(self, checks, errors=None):
        return {"posture": {"score": None, "error": None,
                            "evidence": {"checks": checks, "errors": errors or {}}}}

    def test_unchecked_settings_are_not_reported_as_fixed(self):
        old = self.scan([{"id": "hsts", "status": "issue", "observed": "No HSTS", "severity": "medium"},
                         {"id": "dmarc", "status": "issue", "observed": "No DMARC", "severity": "medium"}])
        new = self.scan([{"id": "dmarc", "status": "issue", "observed": "No DMARC", "severity": "medium"}],
                        errors={"headers": "timed out"})
        d = changes.diff(old, new)
        self.assertEqual(d["gone"], [])
        self.assertEqual(d["appeared"], [])

    def test_really_fixed_setting_is_reported(self):
        old = self.scan([{"id": "hsts", "status": "issue", "observed": "No HSTS", "severity": "medium"}])
        new = self.scan([{"id": "hsts", "status": "ok", "observed": "max-age=31536000"}])
        self.assertEqual([f["fp"] for f in changes.diff(old, new)["gone"]], ["posture|hsts"])

    def test_header_fetch_retried_once(self):
        calls = []

        def flaky(host, path="/"):
            calls.append(host)
            if len(calls) == 1:
                raise TimeoutError("timed out")
            return 200, {"strict-transport-security": "max-age=31536000"}, ""
        with patch.object(posture, "https_get", flaky):
            items, _page = posture.check_headers("acme.example")
        self.assertEqual(len(calls), 2)
        self.assertEqual({i["id"]: i["status"] for i in items}["hsts"], "ok")

    def test_failed_group_shown_on_overview(self):
        import config
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            config.Config.DATABASE_PATH = db
            from app import create_app
            from db import repository as repo
            with patch("collectors.breach_watch.refresh_in_background"):
                app = create_app()
            with repo.connect(db) as conn:
                vid = repo.upsert_vendor(conn, "acme.example", "Other", [], None)
                sid = repo.create_scan(conn, vid)
                repo.save_finding(conn, sid, result("hibp", "breach", 0, "none", {"breaches": []}))
                repo.save_finding(conn, sid, result("posture", "posture", 30, "x", {
                    "checks": [{"id": "dmarc", "status": "issue", "observed": "No DMARC record", "severity": "medium"}],
                    "errors": {"headers": "timed out"}, "checked_at": "2026-12-20 13:41 UTC"}))
                repo.finish_scan(conn, sid)
            html = app.test_client().get(f"/vendors/{vid}").get_data(as_text=True)
            self.assertIn("1 not checked", html)
            self.assertIn("Website security headers", html)
            self.assertIn("timed out", html)
        finally:
            os.remove(db)


class MissingHostTest(unittest.TestCase):
    def scan(self, hosts, cert_rows, ports):
        return {"surface": {"score": None, "evidence": {"hosts": [{"host": h, "ips": []} for h in hosts]}},
                "certs": {"score": None, "evidence": {"hosts": cert_rows}},
                "ports": {"score": 10, "evidence": {"hosts": ports}}}

    def test_host_not_found_is_not_checked_not_fixed(self):
        bad = {"host": "app.acme.example", "status": "name_mismatch", "cert": {"serial": "5E"}}
        old = self.scan(["acme.example", "app.acme.example"], [bad, {"host": "acme.example", "status": "valid"}],
                        [{"ip": "203.0.113.5", "names": ["acme.example"], "ports": [21],
                          "risky": [{"port": 21, "service": "FTP", "points": 20}]}])
        new = self.scan(["acme.example"], [{"host": "acme.example", "status": "valid"}], [])
        new["surface"]["evidence"]["ct_source"] = "Cert Spotter"      # backup list, may be shorter
        d = changes.diff(old, new)
        self.assertEqual(d["gone"], [])
        kinds = {f["kind"] for f in d["not_checked"]}
        self.assertIn("cert-host", kinds)
        self.assertIn("port", kinds)                     # the address was not looked up this time

    def test_host_really_removed_is_gone(self):
        bad = {"host": "app.acme.example", "status": "name_mismatch", "cert": {}}
        old = self.scan(["acme.example", "app.acme.example"], [bad], [])
        new = self.scan(["acme.example"], [], [])                          # same source (crt.sh) both times
        gone = {f["fp"] for f in changes.diff(old, new)["gone"]}
        self.assertIn("host|app.acme.example", gone)
        self.assertIn("cert-host|app.acme.example", gone)

    def test_host_checked_and_fixed_is_reported(self):
        bad = {"host": "app.acme.example", "status": "name_mismatch", "cert": {}}
        old = self.scan(["app.acme.example"], [bad], [])
        new = self.scan(["app.acme.example"], [{"host": "app.acme.example", "status": "valid"}], [])
        self.assertEqual([f["fp"] for f in changes.diff(old, new)["gone"]], ["cert-host|app.acme.example"])
