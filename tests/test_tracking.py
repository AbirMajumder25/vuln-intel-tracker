import unittest
from datetime import datetime, timedelta, timezone

from vulnintel import quality, risk
from tests.helpers import synced_db


class StorageTests(unittest.TestCase):
    def test_resync_does_not_duplicate(self):
        db = synced_db()
        self.assertEqual(db.query("SELECT COUNT(*) AS n FROM cves")[0]["n"], 5)
        self.assertEqual(db.query("SELECT COUNT(*) AS n FROM kev")[0]["n"], 2)

    def test_keeps_epss_history_per_day(self):
        db = synced_db()
        days = db.query("SELECT score_date FROM epss_scores WHERE cve_id = 'CVE-2099-0001' ORDER BY score_date")
        self.assertEqual([d["score_date"] for d in days], ["2026-12-28", "2026-12-29"])


class RiskTests(unittest.TestCase):
    def test_priority_rules(self):
        self.assertEqual(risk.priority(3.0, 0.001, True)[0], "P1")
        self.assertEqual(risk.priority(5.0, 0.2, False)[0], "P2")
        self.assertEqual(risk.priority(9.8, 0.02, False)[0], "P2")
        self.assertEqual(risk.priority(7.5, 0.001, False)[0], "P3")
        self.assertEqual(risk.priority(None, None, False), ("P4", "not scored yet (no CVSS, no EPSS): review once scored"))
        self.assertIn("no CVSS yet", risk.priority(None, 0.3, False)[1])

    def test_ranking_puts_kev_first(self):
        top = risk.ranked(synced_db(), 10)
        self.assertEqual([r["priority"] for r in top[:2]], ["P1", "P1"])
        self.assertEqual(top[0]["cve_id"], "CVE-2099-0100")   # KEV with the highest EPSS

    def test_detects_epss_jump(self):
        changes = risk.epss_changes(synced_db(), min_delta=0.05)
        self.assertEqual([c["cve_id"] for c in changes], ["CVE-2099-0001"])
        self.assertAlmostEqual(changes[0]["delta"], 0.146)

    def test_kev_added_since(self):
        rows = risk.kev_added_since(synced_db(), "2026-12-01")
        self.assertEqual([r["cve_id"] for r in rows], ["CVE-2099-0002"])


class QualityTests(unittest.TestCase):
    def test_flags_missing_epss_and_cvss(self):
        report = quality.run_checks(synced_db())
        checks = {c["check"]: c for c in report["checks"]}
        self.assertEqual(checks["epss_in_range"]["status"], "ok")
        self.assertIn("1 of 5 CVEs have no CVSS", checks["cves_without_cvss"]["detail"])
        self.assertIn("1 of 6 tracked CVEs have no EPSS", checks["epss_coverage"]["detail"])
        self.assertEqual(checks["epss_coverage"]["status"], "warning")

    def test_flags_stale_sources(self):
        later = datetime.now(timezone.utc) + timedelta(days=3)
        report = quality.run_checks(synced_db(), now=later)
        stale = [c for c in report["checks"] if c["check"].endswith("_fresh")]
        self.assertTrue(all(c["status"] == "warning" for c in stale))

    def test_catches_bad_epss_values(self):
        db = synced_db()
        db.execute("UPDATE epss_scores SET epss = 1.7 WHERE cve_id = 'CVE-2099-0003'")
        checks = {c["check"]: c for c in quality.run_checks(db)["checks"]}
        self.assertEqual(checks["epss_in_range"]["status"], "error")


if __name__ == "__main__":
    unittest.main()
