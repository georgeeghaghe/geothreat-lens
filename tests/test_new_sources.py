"""Tests for AI exposure, look-alike domains, AbuseIPDB, Re-verify now, the evidence bundle and disputes."""

import base64
import hashlib
import io
import os
import tempfile
import unittest
import zipfile
from unittest.mock import MagicMock, patch

import changes
import checks
import disputes
import evidence_bundle
import fixes
import proof
import reverify
from collectors import abuseipdb, lookalike
from collectors.common import result

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


# ---------------------------------------------------------------- AI exposure
class ChainTest(unittest.TestCase):
    def test_incomplete_chain_is_its_own_status(self):
        from collectors import certs
        self.assertTrue(certs.incomplete_chain("certificate verify failed: unable to get local issuer certificate (_ssl.c:1006)",
                                               {"self_signed": False}))
        self.assertFalse(certs.incomplete_chain("self-signed certificate", {"self_signed": True}))
        self.assertFalse(certs.incomplete_chain("unable to get local issuer certificate", {"self_signed": True}))
        dims = {"certs": {"evidence": {"hosts": [{"host": "bdi.acme.com", "status": "chain_incomplete",
                                                  "error": "unable to get local issuer certificate", "cert": {"serial": "AB"}}]}}}
        f = changes.extract(dims)["cert-host|bdi.acme.com"]
        self.assertEqual(f["severity"], "medium")
        self.assertIn("incomplete chain", f["label"])
        self.assertEqual(fixes.fix_key(f), "cert_chain")
        self.assertEqual({c["key"]: c for c in checks.run(dims)}["cert_host_chain_incomplete"]["status"], "issue")


class AIExposureTest(unittest.TestCase):
    dims = {"ports": {"score": 40, "error": None, "evidence": {"hosts": [
        {"ip": "203.0.113.7", "names": ["ai.acme.example"], "ports": [443, 11434],
         "risky": [{"port": 11434, "service": "Ollama AI", "points": 30, "why": "no login"}]}]}}}

    def test_fix_card_and_check(self):
        cards = {c["key"]: c for c in fixes.recommend(self.dims, "acme.example")}
        self.assertIn("ai_service", cards)
        self.assertIn("T1496", [t for t, _n in cards["ai_service"]["attack"]])
        res = {c["key"]: c for c in checks.run(self.dims)}
        self.assertEqual(res["ai_exposure"]["status"], "issue")
        self.assertIn("Ollama AI (11434)", res["ai_exposure"]["params"]["list"])

    def test_clean(self):
        dims = {"ports": {"score": 0, "error": None, "evidence": {"hosts": [{"ip": "1.2.3.4", "ports": [443], "risky": []}]}}}
        self.assertEqual({c["key"]: c for c in checks.run(dims)}["ai_exposure"]["status"], "clean")


# ---------------------------------------------------------------- look-alike domains
class LookalikeTest(unittest.TestCase):
    def test_variants(self):
        v = dict(lookalike.variants("acme.com"))
        self.assertIn("acrne.com", v)            # rn looks like m
        self.assertIn("acme-invoice.com", v)
        self.assertIn("acme.net", v)
        self.assertIn("acem.com", v)
        self.assertNotIn("acme.com", v)
        self.assertTrue(all(len(c.split(".")[0]) <= 63 for c in v))
        self.assertIn("acme-invoice.co.uk", dict(lookalike.variants("acme.co.uk")))

    def test_found_owned_and_hijack(self):
        dns = {"acme.com": ["203.0.113.5"], "acrne.com": ["198.51.100.9"], "acme.net": ["203.0.113.5"]}

        def resolver(h):
            if h.startswith("gtl-nx-"):
                return ["192.0.2.99"]                # provider answers every unknown name
            return dns.get(h, ["192.0.2.99"])
        mx = {"acme-invoice.com": ["mx.fraud.example"], "acme.com": ["mail.acme.com"]}
        r = lookalike.collect("acme.com", resolver=resolver, mx_lookup=lambda h: mx.get(h, []),
                              ns_lookup=lambda h: None, rdap_lookup=lambda h: {})
        found = {f["domain"]: f for f in r["raw"]["found"]}
        self.assertEqual(set(found), {"acrne.com", "acme.net", "acme-invoice.com"})
        self.assertTrue(found["acme.net"]["vendor_owned"])
        self.assertFalse(found["acme-invoice.com"]["vendor_owned"])
        self.assertEqual(r["raw"]["mail_capable"], 1)
        f = changes.extract({"lookalike": {"evidence": r["raw"]}})
        self.assertIn("lookalike|acme-invoice.com", f)
        self.assertNotIn("lookalike|acme.net", f)
        self.assertEqual(f["lookalike|acme-invoice.com"]["severity"], "medium")
        p = proof.for_finding(f["lookalike|acrne.com"], {"lookalike": {"evidence": r["raw"]}})
        self.assertEqual(p["confidence"], "confirmed")
        self.assertIn("lookup.icann.org", p["links"][-1]["url"])

    def test_nothing_found(self):
        r = lookalike.collect("acme.com", resolver=lambda h: ["203.0.113.5"] if h == "acme.com" else [],
                              mx_lookup=lambda h: [], ns_lookup=lambda h: None, rdap_lookup=lambda h: {})
        self.assertIn("No recent look-alike domains", r["finding"])
        self.assertEqual({c["key"]: c for c in checks.run({"lookalike": {"evidence": r["raw"]}})}["lookalike"]["status"],
                         "clean")


class LookalikeNoiseTest(unittest.TestCase):
    """Real-world noise seen on a 5-letter .org domain: defensive registrations and old unrelated acronyms."""

    def run_case(self):
        from datetime import date
        dns = {"esaip.org": ["95.141.116.24"], "esaip.fr": ["51.0.0.1"], "esaip-invoice.org": ["198.51.100.4"],
               "easip.org": ["192.0.2.10"]}
        mx = {"esaip.fr": ["mx.ovh.example"], "esaip-invoice.org": ["mx.fraud.example"], "easip.org": ["mx.other.example"]}
        ns = {"esaip.org": ["ns1.host.example", "ns2.host.example"], "esaip.fr": ["ns2.host.example", "ns1.host.example"],
              "esaip-invoice.org": ["ns.cheap.example"], "easip.org": ["ns.other.example"]}
        regs = {"esaip-invoice.org": {"registered": "2026-11-30", "registrar": "Cheap Names"},
                "easip.org": {"registered": "2004-03-01"}}
        return lookalike.collect("esaip.org", resolver=lambda h: dns.get(h, []), mx_lookup=lambda h: mx.get(h, []),
                                 ns_lookup=lambda h: ns.get(h), rdap_lookup=lambda h: regs.get(h, {}),
                                 today=date(2026, 12, 20))

    def test_short_name_has_no_missing_letter_variants(self):
        names = dict(lookalike.variants("esaip.org"))
        self.assertNotIn("esai.org", names)
        self.assertNotIn("esap.org", names)
        self.assertIn("easip.org", names)                 # swapped letters still checked
        self.assertIn("acmecorp.com", dict(lookalike.variants("acmecorpp.com")))   # longer names keep them

    def test_same_dns_servers_means_vendor_own(self):
        found = {f["domain"]: f for f in self.run_case()["raw"]["found"]}
        self.assertTrue(found["esaip.fr"]["vendor_owned"])
        self.assertEqual(found["esaip.fr"]["owned_reason"], "uses the vendor's own DNS servers")

    def test_dates_set_severity(self):
        r = self.run_case()
        f = changes.extract({"lookalike": {"evidence": r["raw"]}})
        self.assertEqual(f["lookalike|esaip-invoice.org"]["severity"], "high")      # new + email
        self.assertIn("registered 2026-11-30", f["lookalike|esaip-invoice.org"]["label"])
        self.assertEqual(f["lookalike|easip.org"]["severity"], "info")              # since 2004
        self.assertIn("probably an unrelated organisation", f["lookalike|easip.org"]["label"])
        self.assertNotIn("lookalike|esaip.fr", f)
        cards = {c["key"]: c for c in fixes.recommend({"lookalike": {"evidence": r["raw"]}}, "esaip.org")}
        self.assertEqual([x["fp"] for x in cards["lookalike_domains"]["findings"]], ["lookalike|esaip-invoice.org"])
        chk = {c["key"]: c for c in checks.run({"lookalike": {"evidence": r["raw"]}})}["lookalike"]
        self.assertEqual(chk["status"], "issue")
        self.assertEqual(chk["params"]["recent"], 1)

    def test_rdap_parsing(self):
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"events": [{"eventAction": "registration", "eventDate": "2026-11-30T08:00:00Z"}],
                                  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Cheap Names"]]]}]}
        s = MagicMock()
        s.get.return_value = resp
        self.assertEqual(lookalike.rdap("x.example", s), {"registered": "2026-11-30", "registrar": "Cheap Names"})
        s.get.return_value = MagicMock(status_code=404)
        self.assertEqual(lookalike.rdap("x.example", s), {})


# ---------------------------------------------------------------- AbuseIPDB
def abuse_session(data_by_ip, status=200):
    def get(url, params=None, headers=None, timeout=None):
        r = MagicMock()
        r.status_code = status
        r.json.return_value = {"data": data_by_ip.get(params["ipAddress"], {})}
        r.raise_for_status.return_value = None
        return r
    s = MagicMock()
    s.get.side_effect = get
    return s


class AbuseTest(unittest.TestCase):
    def test_no_key_is_skipped(self):
        r = abuseipdb.collect("acme.com", ["1.2.3.4"], "")
        self.assertIn("not configured", r["error"])

    def test_reports_and_shared_hosting(self):
        data = {"203.0.113.5": {"abuseConfidenceScore": 80, "totalReports": 40, "numDistinctUsers": 12,
                                "lastReportedAt": "2026-12-18T10:00:00+00:00", "usageType": "Data Center/Web Hosting/Transit",
                                "isp": "Big Host", "domain": "bighost.example", "hostnames": ["server1.bighost.example"]},
                "203.0.113.6": {"abuseConfidenceScore": 90, "totalReports": 50, "numDistinctUsers": 20,
                                "usageType": "Corporate", "domain": "acme.com", "hostnames": ["mail.acme.com"]},
                "203.0.113.7": {"abuseConfidenceScore": 0, "totalReports": 0}}
        r = abuseipdb.collect("acme.com", list(data), "k" * 20, session=abuse_session(data))
        rows = {a["ip"]: a for a in r["raw"]["addresses"]}
        self.assertTrue(rows["203.0.113.5"]["shared"])
        self.assertEqual(rows["203.0.113.5"]["severity"], "medium")      # lowered: shared hosting
        self.assertFalse(rows["203.0.113.6"]["shared"])
        self.assertEqual(rows["203.0.113.6"]["severity"], "high")
        dims = {"abuse": {"score": None, "error": None, "evidence": r["raw"]}}
        found = changes.extract(dims)
        self.assertNotIn("abuse|203.0.113.7", found)
        self.assertIn("shared hosting", found["abuse|203.0.113.5"]["label"])
        cards = {c["key"]: c for c in fixes.recommend(dims, "acme.com")}
        self.assertEqual(len(cards["abuse_reports"]["findings"]), 2)
        self.assertEqual(cards["abuse_reports"]["findings"][0]["proof"]["confidence"], "reported")
        res = {c["key"]: c for c in checks.run(dims)}
        self.assertEqual(res["abuse"]["params"]["shared"], 1)

    def test_bad_key_stops(self):
        s = abuse_session({}, status=401)
        r = abuseipdb.collect("acme.com", ["1.1.1.1", "1.1.1.2"], "bad", session=s)
        self.assertIn("refused", r["error"])
        self.assertEqual(s.get.call_count, 1)


# ---------------------------------------------------------------- Re-verify now
class ReverifyTest(unittest.TestCase):
    def test_run(self):
        findings = [{"kind": "cert-host", "fp": "cert-host|old.acme.com"},
                    {"kind": "cert-host", "fp": "cert-host|app.acme.com"},
                    {"kind": "posture", "fp": "posture|dmarc"}, {"kind": "posture", "fp": "posture|hsts"},
                    {"kind": "lookalike", "fp": "lookalike|acrne.com"},
                    {"kind": "port", "fp": "port|1.2.3.4|3389"}]
        rows = {"old.acme.com": {"status": "expired"}, "app.acme.com": {"status": "valid"}}
        post = result("posture", "posture", 30, "x", {"checks": [
            {"id": "dmarc", "status": "issue", "observed": "No DMARC record"},
            {"id": "hsts", "status": "ok", "observed": "max-age=31536000"}]})
        with patch("reverify.certs.check_host", lambda h: rows[h]), \
             patch("reverify.posture.collect", lambda d: post), \
             patch("reverify.lookalike.resolve", lambda d: ["203.0.113.5"] if d == "acme.com" else []), \
             patch("reverify.lookalike.mx", lambda d: []):
            out = reverify.run("acme.com", findings)
        r = out["results"]
        self.assertEqual(r["cert-host|old.acme.com"], "present")
        self.assertEqual(r["cert-host|app.acme.com"], "fixed")
        self.assertEqual(r["posture|dmarc"], "present")
        self.assertEqual(r["posture|hsts"], "fixed")
        self.assertEqual(r["lookalike|acrne.com"], "fixed")
        self.assertEqual(r["port|1.2.3.4|3389"], "source")
        s = reverify.summary(out)
        self.assertEqual((s["present"], s["fixed"], s["source"]), (2, 3, 1))

    def test_no_dns_never_means_fixed(self):
        findings = [{"kind": "lookalike", "fp": "lookalike|acrne.com"}]
        with patch("reverify.lookalike.resolve", lambda d: []), patch("reverify.lookalike.mx", lambda d: None):
            out = reverify.run("acme.com", findings)
        self.assertEqual(out["results"]["lookalike|acrne.com"], "not_checked")

    def test_unreachable_site_is_not_missing_security_txt(self):
        from collectors import posture

        def down(host, path="/"):
            raise ConnectionRefusedError("refused")
        with patch.object(posture, "https_get", down), \
             patch.object(posture, "dns", lambda n, t: {"answers": [], "ad": False, "status": 0}):
            res = posture.collect("acme.com")
        ids = {c["id"] for c in res["raw"]["checks"]}
        self.assertNotIn("security_txt", ids)
        self.assertIn("security_txt", res["raw"]["errors"])


# ---------------------------------------------------------------- evidence bundle
class BundleTest(unittest.TestCase):
    def contents(self, extra=None):
        v = {"domain": "acme.com", "sector": "Retail", "crown_jewels": ["PII"], "base_score": 30, "multiplier": 1.1}
        dims = {"breach": {"score": 0, "evidence": {"breaches": []}}, **(extra or {})}
        return evidence_bundle.files(v, {"id": 7, "at": "2026-12-20 13:55", "score": 33}, dims, [])

    def test_deterministic_and_verifiable(self):
        c = self.contents()
        a = evidence_bundle.build_zip(c, "2026-12-20 13:55")
        b = evidence_bundle.build_zip(self.contents(), "2026-12-20 13:55")
        self.assertEqual(a, b)
        z = zipfile.ZipFile(io.BytesIO(a))
        names = z.namelist()
        self.assertIn("manifest.sha256", names)
        self.assertIn("sources/breach.json", names)
        manifest = z.read("manifest.sha256")
        for line in manifest.decode().splitlines():
            digest, path = line.split("  ", 1)
            self.assertEqual(hashlib.sha256(z.read(path)).hexdigest(), digest, path)
        self.assertEqual(hashlib.sha256(manifest).hexdigest(), evidence_bundle.fingerprint(c))

    def test_any_change_changes_fingerprint(self):
        other = self.contents({"posture": {"score": 3, "evidence": {"checks": []}}})
        self.assertNotEqual(evidence_bundle.fingerprint(self.contents()), evidence_bundle.fingerprint(other))


# ---------------------------------------------------------------- disputes
class DisputeLogicTest(unittest.TestCase):
    bad = {"certs": {"evidence": {"hosts": [{"host": "old.acme.com", "status": "expired", "cert": {}}]}},
           "surface": {"evidence": {"hosts": [{"host": "old.acme.com"}]}}}
    good = {"certs": {"evidence": {"hosts": [{"host": "old.acme.com", "status": "valid", "cert": {}}]}},
            "surface": {"evidence": {"hosts": [{"host": "old.acme.com"}]}}}
    d = {"fp": "cert-host|old.acme.com", "scan_id": 1, "raised_at": "2026-12-20 14:00 UTC"}

    def test_open_then_confirmed_or_fixed_by_scan(self):
        scans = [{"id": 1, "at": "2026-12-20 13:00"}]
        self.assertEqual(disputes.evaluate(self.d, scans, lambda i: self.bad)["status"], "open")
        scans2 = scans + [{"id": 2, "at": "2026-12-21 09:00"}]
        self.assertEqual(disputes.evaluate(self.d, scans2, lambda i: self.bad)["status"], "confirmed")
        self.assertEqual(disputes.evaluate(self.d, scans2, lambda i: self.bad if i == 1 else self.good)["status"], "fixed")

    def test_reverify_after_dispute_settles_it(self):
        rv = {"checked_at": "2026-12-20 14:30 UTC", "results": {"cert-host|old.acme.com": "present"}}
        self.assertEqual(disputes.evaluate(self.d, [{"id": 1, "at": "x"}], lambda i: self.bad, rv)["status"], "confirmed")
        old_rv = {**rv, "checked_at": "2026-12-20 13:30 UTC"}       # before the dispute: does not count
        self.assertEqual(disputes.evaluate(self.d, [{"id": 1, "at": "x"}], lambda i: self.bad, old_rv)["status"], "open")

    def test_accepted_wins(self):
        d = {**self.d, "accepted_at": "2026-12-20 15:00 UTC", "accepted_note": "legacy host, no data"}
        self.assertEqual(disputes.evaluate(d, [], lambda i: {})["status"], "accepted")


# ---------------------------------------------------------------- pages and routes
class RoutesTest(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.key = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.env = patch.dict(os.environ, {"GEOTHREAT_KEY_FILE": os.path.join(self.key.name, "k"), "ABUSEIPDB_API_KEY": ""})
        self.env.start()
        import security
        security.reset_cipher()
        import config
        config.Config.DATABASE_PATH = self.db
        from app import create_app
        from db import repository as repo
        with patch("collectors.breach_watch.refresh_in_background"):
            self.app = create_app()
        self.c = self.app.test_client()
        with repo.connect(self.db) as conn:
            self.vid = repo.upsert_vendor(conn, "acme.example", "Retail", [], None)
            sid = repo.create_scan(conn, self.vid)
            repo.save_finding(conn, sid, result("hibp", "breach", 0, "none", {"breaches": []}))
            repo.save_finding(conn, sid, result("posture", "posture", 30, "x", {"checked_at": "2026-12-20 12:00 UTC", "checks": [
                {"id": "dmarc", "status": "issue", "observed": "No DMARC record", "severity": "medium",
                 "command": "nslookup -type=TXT _dmarc.acme.example"}]}))
            repo.finish_scan(conn, sid)

    def tearDown(self):
        self.env.stop()
        import security
        security.reset_cipher()
        os.remove(self.db)
        self.key.cleanup()

    def test_dispute_flow_and_audit(self):
        r = self.c.post(f"/vendors/{self.vid}/disputes", data={"fp": "posture|dmarc", "reason": "We publish DMARC",
                                                               "raised_by": "Jane, Acme IT"})
        self.assertEqual(r.status_code, 302)
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("We publish DMARC", page)
        self.assertIn("Waiting for Re-verify now or the next scan.", page)
        self.assertIn("Disputed", page)
        # unknown finding refused
        self.c.post(f"/vendors/{self.vid}/disputes", data={"fp": "posture|nope", "reason": "x"})
        with self.app.app_context():
            from db import repository as repo
            with repo.connect(self.db) as conn:
                self.assertEqual(len(disputes.rows(conn, self.vid)), 1)
                did = disputes.rows(conn, self.vid)[0]["id"]
        self.c.post(f"/vendors/{self.vid}/disputes/{did}/accept", data={"note": "Low impact", "by": "George"})
        audit = self.c.get(f"/vendors/{self.vid}/approval/audit").get_data(as_text=True)
        self.assertIn("Accepted risk", audit)
        self.assertIn("Low impact", audit)

    def test_reverify_route(self):
        post = result("posture", "posture", 0, "x", {"checks": [{"id": "dmarc", "status": "ok", "observed": "DMARC p=reject"}]})
        with patch("reverify.posture.collect", lambda d: post):
            r = self.c.post(f"/vendors/{self.vid}/reverify")
        self.assertEqual(r.status_code, 302)
        page = self.c.get(f"/vendors/{self.vid}/reports").get_data(as_text=True)
        self.assertIn("1 fixed", page)
        self.assertIn("Fixed", page)
        pdf = self.c.get(f"/vendors/{self.vid}/report/technical/print").get_data(as_text=True)
        self.assertIn("Re-verified", pdf)

    def test_bundle_download_matches_pdf_fingerprint(self):
        r = self.c.get(f"/vendors/{self.vid}/evidence.zip")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "application/zip")
        z = zipfile.ZipFile(io.BytesIO(r.data))
        fp = hashlib.sha256(z.read("manifest.sha256")).hexdigest()
        self.assertEqual(r.headers["X-Evidence-Fingerprint"], fp)
        self.assertIn(fp, self.c.get(f"/vendors/{self.vid}/report/technical/print").get_data(as_text=True))

    def test_source_key_saved_encrypted(self):
        r = self.c.post("/settings/sources", data={"abuseipdb_key": "abcd1234efgh5678wxyz"})
        self.assertEqual(r.status_code, 302)
        from db import repository as repo
        import source_keys
        with repo.connect(self.db) as conn:
            raw = conn.execute("SELECT value FROM app_meta WHERE key='src.abuseipdb.key'").fetchone()["value"]
            self.assertTrue(raw.startswith("enc:v1:"))
            self.assertEqual(source_keys.get(conn, "abuseipdb"), "abcd1234efgh5678wxyz")
        page = self.c.get("/settings").get_data(as_text=True)
        self.assertIn("…wxyz", page)
        self.assertNotIn("abcd1234efgh5678wxyz", page)


if __name__ == "__main__":
    unittest.main()
