"""Combine CVSS (how bad), EPSS (how likely) and KEV (already exploited) into one priority.

The rules are deliberately simple and visible, so every priority can be explained:
  P1  listed in CISA KEV (known to be exploited)
  P2  EPSS >= 0.10, or CVSS >= 9.0 with EPSS >= 0.01
  P3  CVSS >= 7.0
  P4  everything else (CVEs with no CVSS and no EPSS yet are P4 and say so)
"""

EPSS_HIGH = 0.10
EPSS_SOME = 0.01


def priority(cvss, epss, in_kev):
    if in_kev:
        return "P1", "listed in CISA KEV (known exploited)"
    if cvss is None and epss is None:
        return "P4", "not scored yet (no CVSS, no EPSS): review once scored"
    missing = " (no CVSS yet)" if cvss is None else ""
    cvss = cvss or 0.0
    epss = epss or 0.0
    if epss >= EPSS_HIGH:
        return "P2", f"EPSS {epss:.2f} >= {EPSS_HIGH}" + missing
    if cvss >= 9.0 and epss >= EPSS_SOME:
        return "P2", f"critical CVSS {cvss} and EPSS {epss:.3f}"
    if cvss >= 7.0:
        return "P3", f"CVSS {cvss} >= 7.0"
    return "P4", "low CVSS and low exploit probability" + missing


def ranked(db, limit=20):
    """CVEs sorted by priority, then EPSS, then CVSS."""
    cves = {r["cve_id"]: r for r in db.query("SELECT * FROM cves")}
    kev = {r["cve_id"]: r for r in db.query("SELECT * FROM kev")}
    epss = db.latest_epss()
    rows = []
    for cve_id in set(cves) | set(kev):
        c = cves.get(cve_id, {})
        latest = epss.get(cve_id, [{}])[0]
        p, reason = priority(c.get("cvss_score"), latest.get("epss"), cve_id in kev)
        rows.append({"cve_id": cve_id, "priority": p, "reason": reason,
                     "cvss": c.get("cvss_score"), "epss": latest.get("epss"),
                     "in_kev": cve_id in kev, "ransomware": kev.get(cve_id, {}).get("ransomware"),
                     "description": (c.get("description") or kev.get(cve_id, {}).get("name") or "")[:200]})
    rows.sort(key=lambda r: (r["priority"], -(r["epss"] or 0), -(r["cvss"] or 0), r["cve_id"]))
    return rows[:limit]


def epss_changes(db, min_delta=0.05):
    """CVEs whose EPSS moved by at least `min_delta` between their last two scores."""
    out = []
    for cve_id, scores in db.latest_epss().items():
        if len(scores) < 2:
            continue
        new, old = scores
        delta = new["epss"] - old["epss"]
        if abs(delta) >= min_delta:
            out.append({"cve_id": cve_id, "from_date": old["score_date"], "to_date": new["score_date"],
                        "from": old["epss"], "to": new["epss"], "delta": round(delta, 5)})
    return sorted(out, key=lambda r: -abs(r["delta"]))


def kev_added_since(db, since):
    return db.query("SELECT cve_id, vendor, product, date_added, ransomware FROM kev "
                    "WHERE date_added >= ? ORDER BY date_added DESC, cve_id", (since,))
