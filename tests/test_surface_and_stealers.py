"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_surface_and_stealers.py: offline tests for subdomain discovery,
subdomain-aware exposure checks and the infostealer collector
"""

import unittest
from datetime import date
from unittest.mock import MagicMock

import requests

import scoring
from collectors import infostealers, shodan, subdomains

TODAY = date(2026, 12, 10)

CT = [
    {"name_value": "acme.com\nwww.acme.com", "not_after": "2027-03-01T00:00:00"},
    {"name_value": "*.acme.com", "not_after": "2025-03-01T00:00:00"},   # old wildcard, no longer covers
    {"name_value": "staging.acme.com", "not_after": "2025-01-01T00:00:00"},
    {"name_value": "staging.acme.com", "not_after": "2026-06-01T00:00:00"},
    {"name_value": "vpn.acme.com", "not_after": "2027-05-01T00:00:00"},
    {"name_value": "gone.acme.com", "not_after": "2027-05-01T00:00:00"},
    {"name_value": "acme.com.evil.net\nuser@acme.com", "not_after": "2027-05-01T00:00:00"},
]
DNS = {"acme.com": ["203.0.113.10"], "www.acme.com": ["203.0.113.10"],
       "staging.acme.com": ["203.0.113.20"], "vpn.acme.com": ["203.0.113.30"], "gone.acme.com": []}


def json_session(body, status=200):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body
    r.raise_for_status.return_value = None
    s = MagicMock()
    s.get.return_value = r
    return s


class TestSubdomains(unittest.TestCase):
    def run_collect(self):
        return subdomains.collect("acme.com", session=json_session(CT), resolver=lambda h: DNS.get(h, []), today=TODAY)

    def test_parse_keeps_real_names_and_newest_expiry(self):
        names, wildcards = subdomains.parse_ct(CT, "acme.com")
        self.assertEqual(wildcards, {"acme.com": "2025-03-01"})
        self.assertNotIn("*.acme.com", names)
        self.assertNotIn("acme.com.evil.net", names)
        self.assertEqual(names["staging.acme.com"], "2026-06-01")

    def test_only_live_hosts_and_flags(self):
        out = self.run_collect()
        hosts = {h["host"]: h for h in out["raw"]["hosts"]}
        self.assertNotIn("gone.acme.com", hosts)
        self.assertTrue(hosts["staging.acme.com"]["cert_expired"])
        self.assertEqual(hosts["staging.acme.com"]["sensitive"], ["staging"])
        self.assertEqual(hosts["vpn.acme.com"]["sensitive"], ["vpn"])
        self.assertIn("4 live hosts", out["finding"])
        self.assertIsNone(out["score"])

    def test_wildcard_certificate_prevents_false_expired_alarm(self):
        ct = [{"name_value": "www.acme.com", "not_after": "2024-12-08T00:00:00"},
              {"name_value": "*.acme.com", "not_after": "2027-02-05T00:00:00"},
              {"name_value": "old.api.acme.com", "not_after": "2023-01-01T00:00:00"}]
        out = subdomains.collect("acme.com", session=json_session(ct),
                                 resolver=lambda h: ["203.0.113.9"], today=TODAY)
        hosts = {h["host"]: h for h in out["raw"]["hosts"]}
        self.assertFalse(hosts["www.acme.com"]["cert_expired"])
        self.assertTrue(hosts["www.acme.com"]["cert_wildcard"])
        self.assertEqual(hosts["www.acme.com"]["cert_expiry"], "2027-02-05")
        # *.acme.com does not cover two levels down
        self.assertTrue(hosts["old.api.acme.com"]["cert_expired"])

    def test_sensitive_fragments(self):
        self.assertIn("adm", subdomains.sensitive_words("gophishadm.acme.com", "acme.com"))
        self.assertEqual(subdomains.sensitive_words("shop.acme.com", "acme.com"), [])

    def test_all_certificate_logs_down_is_error(self):
        s = MagicMock()
        s.get.side_effect = requests.ConnectionError("busy")
        waits = []
        out = subdomains.collect("acme.com", session=s, resolver=lambda h: [], sleep=waits.append)
        self.assertIn("Certificate logs unavailable", out["error"])
        self.assertEqual(s.get.call_count, 4)            # crt.sh 3 times, then Cert Spotter
        self.assertEqual(waits, [3, 8])

    def test_crtsh_retried_then_ok(self):
        ok = json_session(CT).get.return_value
        s = MagicMock()
        s.get.side_effect = [requests.HTTPError("404 Client Error"), ok]
        out = subdomains.collect("acme.com", session=s, resolver=lambda h: DNS.get(h, []), today=TODAY,
                                 sleep=lambda w: None)
        self.assertIsNone(out["error"])
        self.assertEqual(out["raw"]["ct_source"], "crt.sh")

    def test_cert_spotter_fallback(self):
        spot = MagicMock()
        spot.raise_for_status.return_value = None
        spot.json.return_value = [{"dns_names": ["acme.com", "www.acme.com"], "not_after": "2030-01-01T00:00:00Z"}]
        s = MagicMock()
        s.get.side_effect = [requests.HTTPError("404")] * 3 + [spot]
        out = subdomains.collect("acme.com", session=s, resolver=lambda h: DNS.get(h, []), today=TODAY,
                                 sleep=lambda w: None)
        self.assertIsNone(out["error"])
        self.assertEqual(out["raw"]["ct_source"], "Cert Spotter")
        self.assertIn("www.acme.com", [h["host"] for h in out["raw"]["hosts"]])
        self.assertIn("api.certspotter.com", s.get.call_args_list[-1].args[0])

    def test_shodan_names_the_subdomain(self):
        surface = self.run_collect()["raw"]["hosts"]
        by_ip = shodan.addresses("acme.com", surface, lambda d: DNS[d])
        self.assertEqual(by_ip["203.0.113.10"], ["acme.com", "www.acme.com"])
        record = {"ports": [443, 3389], "tags": [], "vulns": [], "hostnames": [], "cpes": []}
        score, summary = shodan.score_hosts([{"ip": "203.0.113.20", "names": by_ip["203.0.113.20"], "data": record}])
        self.assertIn("RDP (3389) on staging.acme.com (203.0.113.20)", shodan.describe(summary))
        drivers = scoring.find_drivers({"ports": {"score": score, "evidence": summary}}, TODAY)
        self.assertEqual(drivers[0]["params"]["host"], "staging.acme.com (203.0.113.20)")

    def test_expired_subdomain_certificate_is_a_driver(self):
        surface = self.run_collect()["raw"]
        drivers = scoring.find_drivers({"surface": {"score": None, "evidence": surface}}, TODAY)
        self.assertEqual(drivers[0]["params"]["host"], "staging.acme.com")


class TestInfostealers(unittest.TestCase):
    BODY = {"total": 420, "employees": 12, "users": 405, "third_parties": 3,
            "last_employee_compromised": "2026-08-02T10:00:00.000Z",
            "last_user_compromised": "2026-11-20T08:00:00.000Z",
            "stealers": [{"computer_name": "SHOULD-NOT-BE-KEPT", "credentials": [{"password": "x"}]}]}

    def test_counts_only_nothing_personal_kept(self):
        out = infostealers.collect("acme.com", session=json_session(self.BODY), today=TODAY)
        self.assertEqual(out["raw"]["employees"], 12)
        self.assertEqual(out["raw"]["last_employee"], "2026-08-02")
        self.assertNotIn("SHOULD-NOT-BE-KEPT", str(out))
        self.assertNotIn("password", str(out["raw"]))
        self.assertIn("Logins of 12 employees and 405 users", out["finding"])

    def test_login_hosts_keep_hostname_only(self):
        body = {"employees": 3, "users": 1, "totalStealers": 4, "stats": {
            "employees_urls": ["https://idp.acme.com/login?user=bob", "idp.acme.com/sso", "https://mail.other.net/x",
                               "https://moodle.acme.com/login/index.php"],
            "employees_count": [5, 2, 9, 1],
            "clients_urls": [], "clients_count": []}}
        out = infostealers.collect("acme.com", session=json_session(body), today=TODAY)
        self.assertEqual(out["raw"]["employee_login_hosts"], [{"host": "idp.acme.com", "count": 7},
                                                              {"host": "moodle.acme.com", "count": 1}])
        self.assertNotIn("infected_computers", out["raw"])      # totalStealers is the whole database, not this domain
        self.assertNotIn("bob", str(out))
        self.assertNotIn("other.net", str(out))
        self.assertIn("most used on idp.acme.com", out["finding"])

    def test_scoring(self):
        self.assertEqual(infostealers.score({"employees": 0, "users": 0, "last_employee": None}, TODAY), 0)
        self.assertEqual(infostealers.score({"employees": 12, "users": 405, "last_employee": "2026-08-02"}, TODAY), 65)
        old = infostealers.score({"employees": 12, "users": 0, "last_employee": "2022-01-01"}, TODAY)
        self.assertEqual(old, 45)

    def test_recent_employee_theft_is_a_driver(self):
        s = infostealers.summarise(self.BODY)
        drivers = scoring.find_drivers({"credentials": {"score": 65, "evidence": s}}, TODAY)
        self.assertEqual(drivers[0]["floor"], scoring.FLOOR_STOLEN_EMPLOYEE_LOGINS)

    def test_clean_domain(self):
        out = infostealers.collect("acme.com", session=json_session({"total": 0, "employees": 0, "users": 0}), today=TODAY)
        self.assertEqual(out["score"], 0)
        self.assertIn("No infostealer", out["finding"])

    def test_service_down_is_error(self):
        s = MagicMock()
        s.get.side_effect = requests.Timeout("slow")
        self.assertIn("Hudson Rock lookup failed", infostealers.collect("acme.com", session=s)["error"])


if __name__ == "__main__":
    unittest.main()
