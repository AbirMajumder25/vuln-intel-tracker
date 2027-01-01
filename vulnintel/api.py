"""FastAPI service.  Run:  uvicorn vulnintel.api:app --reload   then open /docs"""
from fastapi import FastAPI, HTTPException, Query

from vulnintel import quality, risk
from vulnintel.db import Database

app = FastAPI(title="Vulnerability Intelligence Tracker",
              description="NVD + CISA KEV + EPSS in one place, with transparent priorities and data quality checks.",
              version="1.0.0")
db = Database()


@app.get("/health")
def health():
    counts = {t: db.query(f"SELECT COUNT(*) AS n FROM {t}")[0]["n"] for t in ("cves", "kev", "epss_scores")}
    return {"status": "ok", **counts}


@app.get("/cves/{cve_id}")
def cve(cve_id: str):
    cve_id = cve_id.upper()
    rows = db.query("SELECT * FROM cves WHERE cve_id = ?", (cve_id,))
    kev_row = db.query("SELECT * FROM kev WHERE cve_id = ?", (cve_id,))
    history = db.query("SELECT score_date, epss, percentile FROM epss_scores WHERE cve_id = ? "
                       "ORDER BY score_date", (cve_id,))
    if not rows and not kev_row:
        raise HTTPException(404, f"{cve_id} is not tracked")
    c = rows[0] if rows else {}
    latest = history[-1]["epss"] if history else None
    p, reason = risk.priority(c.get("cvss_score"), latest, bool(kev_row))
    return {"cve": c or {"cve_id": cve_id}, "kev": kev_row[0] if kev_row else None,
            "epss_history": history, "priority": p, "reason": reason}


@app.get("/top")
def top(limit: int = Query(20, ge=1, le=200)):
    return risk.ranked(db, limit)


@app.get("/changes/epss")
def changes(min_delta: float = Query(0.05, ge=0, le=1)):
    return risk.epss_changes(db, min_delta)


@app.get("/kev/new")
def kev_new(since: str = Query(..., pattern=r"^\d{4}-\d{2}-\d{2}$")):
    return risk.kev_added_since(db, since)


@app.get("/quality")
def quality_report():
    return quality.run_checks(db)
