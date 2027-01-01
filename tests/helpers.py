import json
from pathlib import Path

from vulnintel.db import Database
from vulnintel.sync import sync_all

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text())


def fake_nvd(url, params=None, headers=None):
    return load("nvd_page1.json") if params["startIndex"] == 0 else load("nvd_page2.json")


def fake_kev(url, params=None, headers=None):
    return load("kev.json")


def fake_epss(date):
    def fetch(url, params=None, headers=None):
        data = load(f"epss_{date}.json")
        wanted = set(params["cve"].split(","))
        data["data"] = [d for d in data["data"] if d["cve"] in wanted]
        return data
    return fetch


def synced_db():
    """A database after two daily syncs, so EPSS history exists."""
    db = Database("sqlite:///:memory:")
    for day in ("2026-12-28", "2026-12-29"):
        sync_all(db, days=7, nvd_fetch=fake_nvd, kev_fetch=fake_kev,
                 epss_fetch=fake_epss(day), epss_date=day)
    return db
