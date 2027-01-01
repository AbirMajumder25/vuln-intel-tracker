import unittest

from vulnintel.sources import epss, kev, nvd
from tests.helpers import fake_nvd, load


class NvdTests(unittest.TestCase):
    def test_pages_through_all_results(self):
        rows = nvd.fetch_modified(days=7, fetch=fake_nvd, pause=0)
        self.assertEqual([r["cve_id"] for r in rows], [f"CVE-2099-000{i}" for i in range(1, 6)])

    def test_prefers_primary_nvd_score(self):
        row = nvd.parse_cve(load("nvd_page1.json")["vulnerabilities"][0])
        self.assertEqual((row["cvss_score"], row["cvss_severity"], row["cvss_version"]), (9.8, "CRITICAL", "3.1"))

    def test_reads_cvss_v4_and_english_description(self):
        row = nvd.parse_cve(load("nvd_page2.json")["vulnerabilities"][0])
        self.assertEqual(row["cvss_version"], "4.0")
        self.assertTrue(row["description"].startswith("Sample vulnerability"))

    def test_unscored_cve_keeps_none(self):
        row = nvd.parse_cve(load("nvd_page2.json")["vulnerabilities"][1])
        self.assertIsNone(row["cvss_score"])

    def test_long_ranges_are_split_into_120_day_windows(self):
        calls = []

        def fetch(url, params=None, headers=None):
            calls.append(params["lastModStartDate"])
            return {"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []}
        nvd.fetch_modified(days=300, fetch=fetch, pause=0)
        self.assertEqual(len(calls), 3)


class KevTests(unittest.TestCase):
    def test_parses_and_drops_duplicates(self):
        feed = kev.parse_feed(load("kev.json"))
        self.assertEqual([r["cve_id"] for r in feed["rows"]], ["CVE-2099-0002", "CVE-2099-0100"])
        self.assertEqual(feed["rows"][0]["ransomware"], "Known")

    def test_rejects_feed_with_wrong_count(self):
        data = load("kev.json")
        data["count"] = 99
        with self.assertRaises(kev.FeedError):
            kev.parse_feed(data)


class EpssTests(unittest.TestCase):
    def test_converts_strings_to_numbers(self):
        rows = epss.parse(load("epss_2026-12-29.json"))
        self.assertIsInstance(rows[0]["epss"], float)
        self.assertTrue(all(0 <= r["epss"] <= 1 for r in rows))

    def test_batches_requests(self):
        sizes = []

        def fetch(url, params=None, headers=None):
            sizes.append(len(params["cve"].split(",")))
            return {"data": []}
        epss.fetch([f"CVE-2099-{i:04d}" for i in range(250)], fetch_json=fetch)
        self.assertEqual(sizes, [100, 100, 50])


if __name__ == "__main__":
    unittest.main()
