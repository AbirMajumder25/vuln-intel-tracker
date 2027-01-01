"""Data quality checks: look at the data before trusting any priority built on it."""
from datetime import datetime, timedelta, timezone

MAX_AGE_HOURS = {"nvd": 26, "kev": 26, "epss": 26}   # all three sources update daily


def run_checks(db, now=None):
    now = now or datetime.now(timezone.utc)
    checks = []

    def add(name, ok, detail, level="error"):
        checks.append({"check": name, "status": "ok" if ok else level, "detail": detail})

    # 1. Values in valid ranges
    bad_epss = db.query("SELECT COUNT(*) AS n FROM epss_scores "
                        "WHERE epss < 0 OR epss > 1 OR percentile < 0 OR percentile > 1")[0]["n"]
    add("epss_in_range", bad_epss == 0, f"{bad_epss} EPSS rows outside 0-1")
    bad_cvss = db.query("SELECT COUNT(*) AS n FROM cves WHERE cvss_score < 0 OR cvss_score > 10")[0]["n"]
    add("cvss_in_range", bad_cvss == 0, f"{bad_cvss} CVSS scores outside 0-10")

    # 2. Coverage between sources
    total = db.query("SELECT COUNT(*) AS n FROM cves")[0]["n"]
    no_cvss = db.query("SELECT COUNT(*) AS n FROM cves WHERE cvss_score IS NULL")[0]["n"]
    share = no_cvss / total if total else 0
    add("cves_without_cvss", share <= 0.5, f"{no_cvss} of {total} CVEs have no CVSS score yet "
        f"({share:.0%}); NVD often scores new CVEs later", level="warning")
    tracked = db.tracked_ids()
    scored = {r["cve_id"] for r in db.query("SELECT DISTINCT cve_id FROM epss_scores")}
    missing = [c for c in tracked if c not in scored]
    add("epss_coverage", len(missing) <= 0.05 * max(len(tracked), 1),
        f"{len(missing)} of {len(tracked)} tracked CVEs have no EPSS score", level="warning")
    kev_not_in_nvd = db.query("SELECT COUNT(*) AS n FROM kev WHERE cve_id NOT IN (SELECT cve_id FROM cves)")[0]["n"]
    add("kev_in_nvd_window", True, f"{kev_not_in_nvd} KEV CVEs were not modified in the NVD sync window "
        "(expected for older CVEs)", level="info")

    # 3. Freshness of every source
    for source, hours in MAX_AGE_HOURS.items():
        last = db.query("SELECT MAX(finished_at) AS t FROM ingest_runs WHERE source = ?", (source,))[0]["t"]
        if last is None:
            add(f"{source}_fresh", False, "never synced")
            continue
        age = now - datetime.fromisoformat(last)
        add(f"{source}_fresh", age <= timedelta(hours=hours),
            f"last sync {age.total_seconds() / 3600:.1f} h ago (limit {hours} h)", level="warning")

    summary = {s: sum(c["status"] == s for c in checks) for s in ("ok", "info", "warning", "error")}
    return {"summary": summary, "checks": checks}
