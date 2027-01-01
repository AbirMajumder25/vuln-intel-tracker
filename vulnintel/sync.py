"""One sync = NVD (recently modified CVEs) + CISA KEV + today's EPSS for everything tracked."""
from vulnintel.sources import epss, kev, nvd


def sync_all(db, days=7, nvd_fetch=None, kev_fetch=None, epss_fetch=None, epss_date=None):
    report = {}
    cves = nvd.fetch_modified(days=days, **({"fetch": nvd_fetch, "pause": 0} if nvd_fetch else {}))
    report["nvd"] = db.upsert_cves(cves)
    db.log_run("nvd", report["nvd"], f"last {days} days")

    feed = kev.fetch(**({"fetch_json": kev_fetch} if kev_fetch else {}))
    report["kev"] = db.upsert_kev(feed["rows"])
    db.log_run("kev", report["kev"], f"catalog {feed['catalog_version']}")

    scores = epss.fetch(db.tracked_ids(), date=epss_date, **({"fetch_json": epss_fetch} if epss_fetch else {}))
    report["epss"] = db.upsert_epss(scores)
    db.log_run("epss", report["epss"], epss_date or "latest")
    return report
