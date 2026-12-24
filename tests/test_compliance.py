import unittest

import compliance
import fixes


class ComplianceMappingTest(unittest.TestCase):
    def test_every_fix_has_references(self):
        for key in fixes.FIXES:
            groups = compliance.refs(key)
            self.assertTrue(groups, key)
            codes = [g["code"] for g in groups]
            # supplier controls apply to every vendor finding
            self.assertEqual(codes, ["iso27001", "dora", "nis2", "gdpr"], key)
            iso = [i["ref"] for i in groups[0]["items"]]
            self.assertIn("A.5.19", iso)

    def test_no_unknown_keys_in_table(self):
        self.assertEqual(set(compliance.SPECIFIC), set(fixes.FIXES))
        for key in compliance.SPECIFIC:
            for ref in compliance.SPECIFIC[key]:
                self.assertIn(ref, compliance.TOPICS)

    def test_specific_references(self):
        self.assertIn("A.8.8", compliance.as_text("cve_patch"))
        self.assertIn("Art. 21(2)(e)", compliance.as_text("cve_exploited"))
        self.assertIn("A.8.24", compliance.as_text("cert_expired"))
        self.assertIn("Art. 21(2)(j)", compliance.as_text("remote_desktop"))

    def test_order_and_no_duplicates(self):
        iso = [i["ref"] for i in compliance.refs("remote_desktop")[0]["items"]]
        self.assertEqual(iso, ["A.5.19", "A.5.22", "A.8.5", "A.8.20"])
        self.assertEqual(len(iso), len(set(iso)))

    def test_never_claims_compliance(self):
        text = compliance.NOTE.lower()
        self.assertIn("evidence relevant", text)
        for key in fixes.FIXES:
            self.assertNotIn("compliant", compliance.as_text(key).lower())

    def test_unknown_key(self):
        self.assertEqual(compliance.refs("nope"), [])
        self.assertEqual(compliance.as_text("nope"), "")

    def test_coverage_counts_fixes(self):
        cov = compliance.coverage([{"key": "cve_patch"}, {"key": "cert_expired"}])
        iso = {i["ref"]: i["fixes"] for i in cov[0]["items"]}
        self.assertEqual(iso["A.5.19"], 2)
        self.assertEqual(iso["A.8.8"], 1)
        self.assertEqual(compliance.coverage([]), [])


if __name__ == "__main__":
    unittest.main()
