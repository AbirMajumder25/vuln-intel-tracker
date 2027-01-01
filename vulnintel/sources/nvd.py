"""NVD CVE API 2.0: CVEs modified in a time window, with their CVSS score.

Docs: https://nvd.nist.gov/developers/vulnerabilities
Without an API key NVD allows 5 requests per 30 seconds, so we pause between pages.
Set NVD_API_KEY to raise the limit (the key goes in the `apiKey` header).
"""
import os
import time
from datetime import datetime, timedelta, timezone

from vulnintel.sources.http import get_json

URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000          # NVD maximum
MAX_WINDOW_DAYS = 120     # NVD rejects longer lastMod ranges


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def best_cvss(metrics):
    """Prefer CVSS v4.0, then v3.1, v3.0, v2 - and the NVD 'Primary' score where there is one."""
    for key, version in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                         ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        severity = data.get("baseSeverity") or entry.get("baseSeverity")
        return data.get("baseScore"), severity, version
    return None, None, None


def parse_cve(item):
    cve = item["cve"]
    description = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, severity, version = best_cvss(cve.get("metrics", {}))
    return {
        "cve_id": cve["id"],
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "description": description,
        "cvss_score": score,
        "cvss_severity": severity,
        "cvss_version": version,
    }


def fetch_modified(days=7, now=None, fetch=get_json, pause=6.5):
    """All CVEs modified in the last `days` days (split into <=120-day windows)."""
    now = now or datetime.now(timezone.utc)
    api_key = os.getenv("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    if api_key:
        pause = 0.7
    start = now - timedelta(days=days)
    rows = []
    while start < now:
        end = min(start + timedelta(days=MAX_WINDOW_DAYS), now)
        index = 0
        while True:
            data = fetch(URL, params={"lastModStartDate": _iso(start), "lastModEndDate": _iso(end),
                                      "startIndex": index, "resultsPerPage": PAGE_SIZE}, headers=headers)
            rows += [parse_cve(v) for v in data.get("vulnerabilities", [])]
            index += data.get("resultsPerPage", 0)
            if index >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
                break
            time.sleep(pause)
        start = end
    return rows
