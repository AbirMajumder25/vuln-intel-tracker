"""CISA Known Exploited Vulnerabilities (KEV) catalog - one JSON file, updated daily.

Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
"""
from vulnintel.sources.http import get_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class FeedError(ValueError):
    pass


def parse_feed(data):
    vulns = data.get("vulnerabilities", [])
    # Check the feed before trusting it: the declared count must match the entries.
    if data.get("count") is not None and data["count"] != len(vulns):
        raise FeedError(f"KEV count mismatch: header says {data['count']}, found {len(vulns)}")
    rows, seen = [], set()
    for v in vulns:
        cve_id = v.get("cveID", "").strip()
        if not cve_id.startswith("CVE-") or cve_id in seen:
            continue
        seen.add(cve_id)
        rows.append({
            "cve_id": cve_id,
            "vendor": v.get("vendorProject"),
            "product": v.get("product"),
            "name": v.get("vulnerabilityName"),
            "date_added": v.get("dateAdded"),
            "due_date": v.get("dueDate"),
            "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
        })
    return {"catalog_version": data.get("catalogVersion"), "released": data.get("dateReleased"), "rows": rows}


def fetch(fetch_json=get_json):
    return parse_feed(fetch_json(URL))
