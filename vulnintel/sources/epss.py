"""FIRST EPSS: daily probability (0-1) that a CVE is exploited in the next 30 days.

API: https://api.first.org/data/v1/epss  (no key needed)
"""
from vulnintel.sources.http import get_json

URL = "https://api.first.org/data/v1/epss"
BATCH = 100   # CVEs per request


def parse(data):
    rows = []
    for d in data.get("data", []):
        epss, pct = float(d["epss"]), float(d["percentile"])   # the API sends numbers as strings
        rows.append({"cve_id": d["cve"], "score_date": d["date"], "epss": epss, "percentile": pct})
    return rows


def fetch(cve_ids, date=None, fetch_json=get_json):
    rows = []
    for i in range(0, len(cve_ids), BATCH):
        params = {"cve": ",".join(cve_ids[i:i + BATCH])}
        if date:
            params["date"] = date
        rows += parse(fetch_json(URL, params=params))
    return rows
