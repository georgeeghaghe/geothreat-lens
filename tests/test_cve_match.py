"""CVE applicability: NVD's affected products and versions compared with the software Shodan saw.

Fixtures follow the NVD CVE API 2.0 "configurations" format."""

import unittest
from unittest.mock import MagicMock

import changes
import checks
import cve_match
import fixes
import scoring
from collectors import nvd


def cm(criteria, vulnerable=True, **rng):
    m = {"criteria": criteria, "vulnerable": vulnerable}
    m.update(rng)
    return m


def nvd_record(cve_id, configs, cvss=7.5, kev=False):
    rec = {"id": cve_id, "published": "2013-01-01T00:00:00", "descriptions": [{"lang": "en", "value": cve_id + " desc"}],
           "metrics": {"cvssMetricV2": [{"type": "Primary", "cvssData": {"baseScore": cvss, "baseSeverity": "HIGH"}}]},
           "configurations": configs}
    if kev:
        rec["cisaExploitAdd"] = "2024-01-01"
    return rec


RAGNAROK = nvd_record("CVE-2007-4723", [{"operator": "AND", "nodes": [
    {"operator": "OR", "cpeMatch": [cm("cpe:2.3:a:ragnarok_online_control_panel:ragnarok_online_control_panel:4.3.4a:*:*:*:*:*:*:*")]},
    {"operator": "OR", "cpeMatch": [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", vulnerable=False)]}]}])
MOD_FCGID = nvd_record("CVE-2013-4365", [{"nodes": [{"operator": "OR", "cpeMatch": [
    cm("cpe:2.3:a:apache:mod_fcgid:*:*:*:*:*:*:*:*", versionEndExcluding="2.3.9")]}]}])
APACHE_RANGE = nvd_record("CVE-2024-38476", [{"nodes": [{"operator": "OR", "cpeMatch": [
    cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", versionStartIncluding="2.4.0", versionEndExcluding="2.4.60")]}]}], cvss=9.8)
APACHE_OLD_EXACT = nvd_record("CVE-2006-0001", [{"nodes": [{"operator": "OR", "cpeMatch": [
    cm("cpe:2.3:a:apache:http_server:2.2.3:*:*:*:*:*:*:*")]}]}])
NGINX = nvd_record("CVE-2021-23017", [{"nodes": [{"operator": "OR", "cpeMatch": [
    cm("cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding="0.6.18", versionEndExcluding="1.20.1")]}]}])
OPENSSH = nvd_record("CVE-2019-6111", [{"nodes": [{"operator": "OR", "cpeMatch": [
    cm("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding="8.0")]}]}])
NOT_ANALYSED = nvd_record("CVE-2026-9999", [])

APACHE_2472 = ["cpe:/a:apache:http_server:2.4.72", "cpe:/o:debian:debian_linux"]


def judge(record, seen):
    return cve_match.assess(cve_match.affects_from_nvd(record), seen)


class AssessTest(unittest.TestCase):
    def test_application_running_on_apache_is_unlikely(self):
        r = judge(RAGNAROK, APACHE_2472)
        self.assertEqual(r["status"], "unlikely")
        self.assertIn("ragnarok", r["reason"])
        self.assertIn("not seen", r["reason"])

    def test_addon_module_not_seen_is_unlikely(self):
        r = judge(MOD_FCGID, APACHE_2472)
        self.assertEqual(r["status"], "unlikely")
        self.assertIn("mod fcgid", r["reason"])

    def test_version_ranges(self):
        self.assertEqual(judge(APACHE_RANGE, APACHE_2472)["status"], "unlikely")           # 2.4.72 is fixed
        self.assertIn("before 2.4.60", judge(APACHE_RANGE, APACHE_2472)["reason"])
        self.assertEqual(judge(APACHE_RANGE, ["cpe:/a:apache:http_server:2.4.58"])["status"], "match")
        self.assertEqual(judge(APACHE_RANGE, ["cpe:/a:apache:http_server"])["status"], "possible")  # no version
        self.assertEqual(judge(APACHE_OLD_EXACT, APACHE_2472)["status"], "unlikely")
        self.assertEqual(judge(APACHE_OLD_EXACT, ["cpe:/a:apache:http_server:2.2.3"])["status"], "match")

    def test_vendor_renames_and_letters_in_versions(self):
        self.assertEqual(judge(NGINX, ["cpe:/a:igor_sysoev:nginx:1.18.0"])["status"], "match")
        self.assertEqual(judge(NGINX, ["cpe:/a:f5:nginx:1.27.5"])["status"], "unlikely")
        self.assertEqual(judge(OPENSSH, ["cpe:/a:openbsd:openssh:7.9p1"])["status"], "match")
        self.assertEqual(judge(OPENSSH, ["cpe:/a:openbsd:openssh:9.2p1"])["status"], "unlikely")

    def test_not_analysed_stays_possible(self):
        self.assertEqual(judge(NOT_ANALYSED, APACHE_2472)["status"], "possible")
        self.assertEqual(cve_match.assess(None, APACHE_2472)["status"], "possible")

    def test_and_config_needs_every_part(self):
        both = nvd_record("CVE-2020-0002", [{"operator": "AND", "nodes": [
            {"cpeMatch": [cm("cpe:2.3:a:phpmyadmin:phpmyadmin:*:*:*:*:*:*:*:*", versionEndExcluding="5.0")]},
            {"cpeMatch": [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", vulnerable=False)]}]}])
        self.assertEqual(judge(both, ["cpe:/a:phpmyadmin:phpmyadmin:4.9.1"] + APACHE_2472)["status"], "match")
        self.assertEqual(judge(both, APACHE_2472)["status"], "unlikely")


def nvd_session(records):
    def get(url, params=None, headers=None, timeout=None):
        r = MagicMock(status_code=200)
        r.json.return_value = {"vulnerabilities": [{"cve": records[params["cveId"]]}]}
        return r
    s = MagicMock()
    s.get.side_effect = get
    return s


class DistroTest(unittest.TestCase):
    """mod_fcgid case: NVD also lists Debian as the system that shipped the vulnerable package."""

    def test_debian_seen_does_not_make_a_module_cve_apply(self):
        rec = nvd_record("CVE-2013-4365", [
            {"nodes": [{"cpeMatch": [cm("cpe:2.3:a:apache:mod_fcgid:*:*:*:*:*:*:*:*", versionEndExcluding="2.3.9")]}]},
            {"nodes": [{"cpeMatch": [cm("cpe:2.3:o:debian:debian_linux:6.0:*:*:*:*:*:*:*"),
                                     cm("cpe:2.3:o:debian:debian_linux:7.0:*:*:*:*:*:*:*"),
                                     cm("cpe:2.3:o:opensuse:opensuse:12.3:*:*:*:*:*:*:*")]}]}])
        r = judge(rec, APACHE_2472 + ["cpe:/o:debian:debian_linux"])
        self.assertEqual(r["status"], "unlikely")
        self.assertIn("mod fcgid", r["reason"])
        self.assertNotIn("debian", r["reason"])
        self.assertNotIn("opensuse", r["reason"])

    def test_names_not_repeated(self):
        self.assertEqual(cve_match._name({"vendor": "ragnarok_online_control_panel_project",
                                          "product": "ragnarok_online_control_panel"}), "ragnarok online control panel")
        self.assertEqual(cve_match._name({"vendor": "trustwave", "product": "modsecurity"}), "trustwave modsecurity")

    def test_kernel_cves_still_count(self):
        rec = nvd_record("CVE-2022-0847", [{"nodes": [{"cpeMatch": [
            cm("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", versionStartIncluding="5.8", versionEndExcluding="5.16.11")]}]}])
        self.assertEqual(judge(rec, ["cpe:/o:linux:linux_kernel:5.10.0"])["status"], "match")
        self.assertEqual(judge(rec, ["cpe:/o:linux:linux_kernel"])["status"], "possible")

    def test_old_cache_format_is_refetched(self):
        import json, os, sqlite3, tempfile
        fd, db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE nvd_cache (cve_id TEXT PRIMARY KEY, data TEXT, fetched_at TEXT)")
            from datetime import datetime, timezone
            conn.execute("INSERT INTO nvd_cache VALUES (?, ?, ?)", ("CVE-2013-4365",
                         json.dumps({"id": "CVE-2013-4365", "affects": []}), datetime.now(timezone.utc).isoformat()))
            conn.commit()
            conn.close()
            self.assertIsNone(nvd._cache_get(db, "CVE-2013-4365"))
        finally:
            os.remove(db)

    def test_surface_counts_only_cves_that_may_apply(self):
        from db.repository import build_surface
        surface = {"hosts": [{"host": "phobos.acme.org", "ips": ["54.36.100.126"], "sensitive": []}]}
        ports = {"hosts": [{"ip": "54.36.100.126", "risky": [], "ports": [443], "vulns": ["CVE-A", "CVE-B", "CVE-C"],
                            "cve_count": 3}]}
        cves = {"cves": [{"id": "CVE-A", "match": {"status": "unlikely"}}, {"id": "CVE-B", "match": {"status": "unlikely"}},
                         {"id": "CVE-C", "match": {"status": "possible"}}]}
        rows = build_surface(surface, ports, {}, {}, {}, cves)
        self.assertEqual(rows[0]["cve_count"], 1)


class CollectorTest(unittest.TestCase):
    """The real case from an Apache 2.4.72 server: Shodan suggested old CVEs for modules and other products."""

    def run_collect(self):
        records = {r["id"]: r for r in (RAGNAROK, MOD_FCGID, APACHE_RANGE, NOT_ANALYSED)}
        hosts = [{"ip": "54.36.100.126", "cpes": APACHE_2472, "vulns": list(records)}]
        return nvd.collect(list(records), api_key="k", db_path=None, session=nvd_session(records),
                           sleep=lambda s: None, hosts=hosts)

    def test_unlikely_not_counted(self):
        r = self.run_collect()
        by = {c["id"]: c for c in r["raw"]["cves"]}
        self.assertEqual(by["CVE-2007-4723"]["match"]["status"], "unlikely")
        self.assertEqual(by["CVE-2013-4365"]["match"]["status"], "unlikely")
        self.assertEqual(by["CVE-2024-38476"]["match"]["status"], "unlikely")   # 9.8 but fixed in 2.4.60
        self.assertEqual(by["CVE-2026-9999"]["match"]["status"], "possible")
        self.assertEqual(r["raw"]["unlikely_count"], 3)
        self.assertEqual(r["score"], round(7.5 * 7))            # only the one that cannot be ruled out
        self.assertIn("3 set aside as unlikely matches", r["finding"])
        dims = {"cves": {"score": r["score"], "error": None, "evidence": r["raw"]}}
        found = changes.extract(dims)
        self.assertEqual(found["cve|CVE-2007-4723"]["severity"], "info")
        self.assertIn("unlikely match", found["cve|CVE-2007-4723"]["label"])
        keys = {f["fp"] for c in fixes.recommend(dims, "acme.com") for f in c["findings"]}
        self.assertNotIn("cve|CVE-2024-38476", keys)
        self.assertNotIn("cve|CVE-2007-4723", keys)
        self.assertEqual(scoring.find_drivers(dims), [])          # the 9.8 no longer sets a critical floor
        res = {c["key"]: c for c in checks.run(dims)}
        self.assertEqual(res["cves_aside"]["params"]["n"], 3)

    def test_kev_still_counts_when_it_applies(self):
        rec = nvd_record("CVE-2024-38476", APACHE_RANGE["configurations"], cvss=9.8, kev=True)
        hosts = [{"ip": "1.2.3.4", "cpes": ["cpe:/a:apache:http_server:2.4.58"], "vulns": ["CVE-2024-38476"]}]
        r = nvd.collect(["CVE-2024-38476"], "k", None, nvd_session({"CVE-2024-38476": rec}), lambda s: None, hosts)
        self.assertEqual(r["raw"]["cves"][0]["match"]["status"], "match")
        self.assertEqual(r["score"], 85)
        dims = {"cves": {"score": r["score"], "evidence": r["raw"]}}
        self.assertEqual(scoring.find_drivers(dims)[0]["floor"], scoring.FLOOR_EXPLOITED_CVE)


if __name__ == "__main__":
    unittest.main()


class HeaderAndSecurityTxtTest(unittest.TestCase):
    def test_clickjacking_rules(self):
        from collectors import posture
        c = lambda xfo=None, csp=None: posture.clickjacking(xfo, csp, "curl")
        self.assertEqual(c("DENY")["status"], "ok")
        self.assertEqual(c("sameorigin")["status"], "ok")
        bad = c("ALLOW-FROM https://wtf.roflcopter.fr")
        self.assertEqual(bad["status"], "issue")
        self.assertIn("ignored by current browsers", bad["observed"])
        self.assertEqual(c(None, "default-src 'self'; frame-ancestors 'none'")["status"], "ok")
        self.assertEqual(c("ALLOW-FROM x", "frame-ancestors 'self'")["status"], "ok")     # CSP wins
        self.assertEqual(c(None, "frame-ancestors *")["status"], "issue")
        self.assertEqual(c("ALLOWALL")["status"], "issue")
        self.assertEqual(c()["status"], "issue")

    def test_security_txt_reasons(self):
        from unittest.mock import patch
        from collectors import posture
        cases = [((404, "text/plain", ""), "does not exist"),
                 ((200, "text/html", "<html>home</html>"), "web page instead"),
                 ((200, "text/plain", "<!doctype html>"), "web page instead"),
                 ((200, "text/plain", "Expires: 2030-01-01T00:00:00Z"), "no Contact line"),
                 ((503, "text/plain", ""), "HTTP 503")]
        for (status, ctype, body), expect in cases:
            with patch.object(posture, "fetch_page", lambda d, p="/": ("u", status, {"content-type": ctype}, body)):
                item = posture.check_security_txt("acme.com")[0]
            self.assertEqual(item["status"], "issue")
            self.assertIn(expect, item["observed"])


class SharedPlatformTest(unittest.TestCase):
    """landing.esaip.org case: an address that also serves other organisations' sites."""

    def hosts(self):
        return [
            {"ip": "185.158.133.1", "names": ["landing.acme.org"], "data": {
                "ports": [80, 443, 2082, 2083, 8080, 8443], "tags": [], "cpes": ["cpe:/a:cloudflare:cloudflare"],
                "vulns": ["CVE-2020-1111"],
                "hostnames": ["gtmworkbench.cotribute.com", "rates.provisionbrokerage.com", "lovable-app.p.l5e.io"]}},
            {"ip": "54.36.100.126", "names": ["phobos.acme.org"], "data": {
                "ports": [22, 80, 443], "tags": [], "cpes": [], "vulns": ["CVE-2021-2222"],
                "hostnames": ["phobos.acme.org"]}},
            {"ip": "149.202.57.56", "names": ["hermes.acme.org"], "data": {      # provider reverse DNS only
                "ports": [80, 443, 3389], "tags": [], "cpes": [], "vulns": [],
                "hostnames": ["56.ip-149-202-57.eu", "vps-b19c721c.vps.ovh.net"]}},
        ]

    def test_shared_detection(self):
        from collectors import shodan
        self.assertTrue(shodan.shared_platform(["a.cotribute.com", "b.provisionbrokerage.com", "c.l5e.io"], "acme.org"))
        self.assertFalse(shodan.shared_platform(["phobos.acme.org", "x.other.com", "y.third.com", "z.four.com"], "acme.org"))
        self.assertFalse(shodan.shared_platform(["56.ip-149-202-57.eu", "vps-b19c721c.vps.ovh.net"], "acme.org"))

    def test_shared_ports_and_cves_not_blamed(self):
        from collectors import shodan
        score, summary = shodan.score_hosts(self.hosts(), "acme.org")
        by = {h["ip"]: h for h in summary["hosts"]}
        self.assertTrue(by["185.158.133.1"]["shared"])
        self.assertNotIn("CVE-2020-1111", summary["cves"])
        self.assertIn("CVE-2021-2222", summary["cves"])
        self.assertNotIn("cPanel", summary["risky_services"])
        self.assertIn("RDP", summary["risky_services"])                # own server with provider rDNS still counts
        dims = {"ports": {"score": score, "error": None, "evidence": summary}}
        found = changes.extract(dims)
        self.assertEqual(found["port|185.158.133.1|2082"]["severity"], "info")
        self.assertIn("belongs to the provider", found["port|185.158.133.1|2082"]["label"])
        keys = {f["fp"] for c in fixes.recommend(dims, "acme.org") for f in c["findings"]}
        self.assertFalse(any(k.startswith("port|185.158.133.1") for k in keys))
        self.assertIn("shared hosting", shodan.describe(summary))

    def test_hostname_guess_is_possible(self):
        import proof
        p = proof.for_finding({"kind": "host", "fp": "host|vpn-test.acme.org"}, {})
        self.assertEqual(p["confidence"], "possible")


class HostnameWordsTest(unittest.TestCase):
    def test_ordinary_words_are_not_dev_systems(self):
        from collectors import subdomains
        self.assertEqual(subdomains.sensitive_words("devenir-ingenieur.acme.org", "acme.org"), [])
        self.assertEqual(subdomains.sensitive_words("devenir-ingenieur-par-apprentissage.acme.org", "acme.org"), [])
        self.assertEqual(subdomains.sensitive_words("attestation.acme.org", "acme.org"), [])
        self.assertEqual(subdomains.sensitive_words("bde-dev.acme.org", "acme.org"), ["dev"])
        self.assertEqual(subdomains.sensitive_words("diagec-dev.acme.org", "acme.org"), ["dev"])
        self.assertIn("dev", subdomains.sensitive_words("webdev.acme.org", "acme.org"))
        self.assertIn("admin", subdomains.sensitive_words("diagec-admin.acme.org", "acme.org"))
