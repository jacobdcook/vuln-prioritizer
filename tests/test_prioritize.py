import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, ".."))
import prioritize as p  # noqa: E402

FX = os.path.join(HERE, "fixtures")


def run():
    findings = p.load_findings(os.path.join(FX, "findings.csv"))
    return p.rank(findings, p.load_assets(os.path.join(FX, "assets.csv")),
                  p.load_kev(os.path.join(FX, "kev.json")),
                  p.load_epss(None, os.path.join(FX, "epss.json")))


class RankTest(unittest.TestCase):
    def test_bad_cve_ids_are_dropped(self):
        self.assertEqual(len(run()), 6)

    def test_exploited_and_exposed_beats_cvss_10(self):
        ranked = run()
        self.assertEqual((ranked[0]["cve"], p.TIERS[ranked[0]["tier"]]), ("CVE-2000-0001", "Fix now"))
        self.assertIn("ransomware", ranked[0]["why"])
        cvss10 = next(r for r in ranked if r["cvss"] == 10.0)
        self.assertEqual(p.TIERS[cvss10["tier"]], "Fix this cycle")

    def test_kev_required_action_and_due_date_are_shown(self):
        ranked = run()
        self.assertEqual(ranked[0]["action"],
                         "Example Gateway Command Injection: Apply mitigations per vendor instructions. (CISA due date 2024-01-23)")
        old_feed_row = next(r for r in ranked if r["cve"] == "CVE-2000-0002")
        not_kev = next(r for r in ranked if r["cve"] == "CVE-2000-0004")
        self.assertEqual((old_feed_row["action"], not_kev["action"]), ("", ""))

    def test_kev_on_low_value_asset_is_this_week(self):
        r = next(r for r in run() if r["cve"] == "CVE-2000-0002")
        self.assertEqual(p.TIERS[r["tier"]], "Fix this week")

    def test_high_epss_on_critical_asset_is_this_week(self):
        r = next(r for r in run() if r["cve"] == "CVE-2000-0004")
        self.assertEqual(p.TIERS[r["tier"]], "Fix this week")

    def test_unknown_asset_is_flagged_not_dropped(self):
        r = next(r for r in run() if r["asset_id"] == "X9")
        self.assertIn("NOT in inventory", r["why"])
        self.assertEqual(p.TIERS[r["tier"]], "Track")

    def test_missing_epss_says_so(self):
        r = next(r for r in run() if r["cve"] == "CVE-2000-0099")
        self.assertIn("no EPSS score", r["why"])

    def test_epss_rounding_never_shows_certainty_or_zero(self):
        self.assertEqual(p.pct(0.99999), ">99.9%")
        self.assertEqual(p.pct(0.9979), "99.8%")
        self.assertEqual(p.pct(0.00395), "0.4%")
        self.assertEqual(p.pct(0.0004), "<0.1%")
        r = p.rank([{"asset_id": "X1", "cve": "CVE-2000-0005", "cvss": 9.0}], {}, {}, {"CVE-2000-0005": 0.99999})[0]
        self.assertIn("EPSS >99.9% chance", r["why"])


class InputTest(unittest.TestCase):
    def write(self, text):
        import tempfile
        f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8-sig")
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_bad_cvss_rows_are_skipped_not_fatal(self):
        path = self.write("asset_id,cve,cvss\nA1,CVE-2000-0001,\nA1,CVE-2000-0002,N/A\nA1,CVE-2000-0003,nan\nA1,CVE-2000-0004,11\nA1,CVE-2000-0005,7.5\n")
        self.assertEqual([f["cve"] for f in p.load_findings(path)], ["CVE-2000-0005"])

    def test_non_ascii_digits_rejected(self):
        path = self.write("asset_id,cve,cvss\nA1,CVE-\u0662\u0660\u0662\u0664-1234,7.0\n")
        self.assertEqual(p.load_findings(path), [])

    def test_internet_facing_spellings_and_unclear_values(self):
        path = self.write("asset_id,hostname,criticality,internet_facing\nA1,h,2,Y\nA2,h,2,n\nA3,h,2,maybe\nA4,h,4.0,no\nA5,h,9,no\n")
        a = p.load_assets(path)
        self.assertTrue(a["A1"]["internet_facing"])
        self.assertFalse(a["A2"]["internet_facing"])
        self.assertTrue(a["A3"]["internet_facing"])
        self.assertEqual(a["A4"]["criticality"], 4)
        self.assertEqual(a["A5"]["criticality"], 3)

    def test_excel_bom_header_works(self):
        path = self.write("asset_id,cve,cvss\nA1,CVE-2000-0001,9.0\n")
        self.assertEqual(len(p.load_findings(path)), 1)

    def test_missing_column_names_the_column(self):
        path = self.write("asset,cve\nA1,CVE-2000-0001\n")
        with self.assertRaises(ValueError) as cm:
            p.load_findings(path)
        self.assertIn("asset_id, cvss", str(cm.exception))

    def test_missing_file_is_a_clean_error(self):
        with self.assertRaises(SystemExit) as cm:
            p.main(["--findings", "/nonexistent.csv", "--kev-file", os.path.join(FX, "kev.json")])
        self.assertIn("error:", str(cm.exception))


class TrivyTest(unittest.TestCase):
    def test_trivy_report_becomes_findings(self):
        found = {f["cve"]: f for f in p.load_trivy(os.path.join(FX, "trivy.json"))}
        # 5 rows in the report: one GHSA id dropped, one CVE listed under two packages kept once
        self.assertEqual(sorted(found), ["CVE-2000-0001", "CVE-2000-0002", "CVE-2000-0004"])
        self.assertEqual(found["CVE-2000-0004"]["cvss"], 5.3)  # highest of the two sources
        self.assertEqual(found["CVE-2000-0001"]["asset_id"], "X1")

    def test_exploited_finding_with_no_cvss_still_ranks_first(self):
        ranked = p.rank(p.load_trivy(os.path.join(FX, "trivy.json")), p.load_assets(os.path.join(FX, "assets.csv")),
                        p.load_kev(os.path.join(FX, "kev.json")), p.load_epss(None, os.path.join(FX, "epss.json")))
        self.assertEqual((ranked[0]["cve"], p.TIERS[ranked[0]["tier"]]), ("CVE-2000-0001", "Fix now"))
        self.assertIn("no CVSS score in scan", ranked[0]["why"])

    def test_non_trivy_json_is_a_clean_error(self):
        with self.assertRaises(SystemExit) as cm:
            p.main(["--trivy", os.path.join(FX, "epss.json"), "--kev-file", os.path.join(FX, "kev.json"),
                    "--epss-file", os.path.join(FX, "epss.json"), "--assets", os.path.join(FX, "assets.csv")])
        self.assertIn("error:", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
