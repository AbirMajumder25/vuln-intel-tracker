import unittest

try:
    from fastapi.testclient import TestClient
    import vulnintel.api as api
except ImportError:
    TestClient = None

from tests.helpers import synced_db


@unittest.skipIf(TestClient is None, "fastapi and httpx are needed for the API tests")
class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        api.db = synced_db()
        cls.client = TestClient(api.app)

    def test_health(self):
        self.assertEqual(self.client.get("/health").json()["cves"], 5)

    def test_cve_detail_has_history_and_priority(self):
        r = self.client.get("/cves/cve-2099-0002").json()
        self.assertEqual(r["priority"], "P1")
        self.assertEqual(len(r["epss_history"]), 2)

    def test_unknown_cve_is_404(self):
        self.assertEqual(self.client.get("/cves/CVE-2099-9999").status_code, 404)

    def test_top_and_changes(self):
        self.assertEqual(self.client.get("/top", params={"limit": 3}).json()[0]["cve_id"], "CVE-2099-0100")
        self.assertEqual(self.client.get("/changes/epss").json()[0]["cve_id"], "CVE-2099-0001")

    def test_kev_new_validates_date(self):
        self.assertEqual(self.client.get("/kev/new", params={"since": "yesterday"}).status_code, 422)

    def test_quality(self):
        self.assertIn("summary", self.client.get("/quality").json())


if __name__ == "__main__":
    unittest.main()
