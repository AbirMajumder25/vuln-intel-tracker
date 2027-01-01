"""Storage for CVEs, KEV entries and EPSS history.

Runs on PostgreSQL in production (DATABASE_URL=postgresql://...) and on SQLite
for tests and quick local runs. The SQL is written once and works on both.
"""
import os
import sqlite3
from datetime import datetime, timezone

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS cves (
        cve_id        TEXT PRIMARY KEY,
        published     TEXT,
        last_modified TEXT,
        status        TEXT,
        description   TEXT,
        cvss_score    REAL,
        cvss_severity TEXT,
        cvss_version  TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS kev (
        cve_id      TEXT PRIMARY KEY,
        vendor      TEXT,
        product     TEXT,
        name        TEXT,
        date_added  TEXT,
        due_date    TEXT,
        ransomware  TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS epss_scores (
        cve_id      TEXT NOT NULL,
        score_date  TEXT NOT NULL,
        epss        REAL NOT NULL,
        percentile  REAL NOT NULL,
        PRIMARY KEY (cve_id, score_date)
    )""",
    """CREATE TABLE IF NOT EXISTS ingest_runs (
        source      TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        rows        INTEGER NOT NULL,
        note        TEXT
    )""",
]


class Database:
    """Thin wrapper so the same queries run on SQLite and PostgreSQL."""

    def __init__(self, url=None):
        url = url or os.getenv("DATABASE_URL", "sqlite:///vulnintel.db")
        if url.startswith("postgres"):
            import psycopg  # only needed for PostgreSQL
            self.conn = psycopg.connect(url)
            self.placeholder = "%s"
        else:
            path = url.replace("sqlite:///", "", 1) if url.startswith("sqlite:///") else url
            self.conn = sqlite3.connect(path, check_same_thread=False)
            self.placeholder = "?"
        for stmt in SCHEMA:
            self.execute(stmt)
        self.conn.commit()

    def _sql(self, sql):
        return sql.replace("?", self.placeholder)

    def execute(self, sql, params=()):
        cur = self.conn.cursor()
        cur.execute(self._sql(sql), params)
        return cur

    def executemany(self, sql, rows):
        cur = self.conn.cursor()
        cur.executemany(self._sql(sql), rows)
        self.conn.commit()
        return len(rows)

    def query(self, sql, params=()):
        cur = self.execute(sql, params)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    # ---- writes -------------------------------------------------------
    def upsert_cves(self, rows):
        return self.executemany(
            """INSERT INTO cves VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT (cve_id) DO UPDATE SET
                 published=excluded.published, last_modified=excluded.last_modified,
                 status=excluded.status, description=excluded.description,
                 cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity,
                 cvss_version=excluded.cvss_version""",
            [(r["cve_id"], r["published"], r["last_modified"], r["status"], r["description"],
              r["cvss_score"], r["cvss_severity"], r["cvss_version"]) for r in rows])

    def upsert_kev(self, rows):
        return self.executemany(
            """INSERT INTO kev VALUES (?,?,?,?,?,?,?)
               ON CONFLICT (cve_id) DO UPDATE SET
                 vendor=excluded.vendor, product=excluded.product, name=excluded.name,
                 date_added=excluded.date_added, due_date=excluded.due_date,
                 ransomware=excluded.ransomware""",
            [(r["cve_id"], r["vendor"], r["product"], r["name"], r["date_added"],
              r["due_date"], r["ransomware"]) for r in rows])

    def upsert_epss(self, rows):
        return self.executemany(
            """INSERT INTO epss_scores VALUES (?,?,?,?)
               ON CONFLICT (cve_id, score_date) DO UPDATE SET
                 epss=excluded.epss, percentile=excluded.percentile""",
            [(r["cve_id"], r["score_date"], r["epss"], r["percentile"]) for r in rows])

    def log_run(self, source, rows, note=""):
        self.execute("INSERT INTO ingest_runs VALUES (?,?,?,?)",
                     (source, datetime.now(timezone.utc).isoformat(timespec="seconds"), rows, note))
        self.conn.commit()

    # ---- reads --------------------------------------------------------
    def cve_ids(self):
        return [r["cve_id"] for r in self.query("SELECT cve_id FROM cves ORDER BY cve_id")]

    def tracked_ids(self):
        """Every CVE we know from NVD or KEV: these get EPSS scores."""
        rows = self.query("SELECT cve_id FROM cves UNION SELECT cve_id FROM kev")
        return sorted(r["cve_id"] for r in rows)

    def latest_epss(self):
        """Latest and previous EPSS score per CVE, for change tracking."""
        rows = self.query("SELECT cve_id, score_date, epss, percentile FROM epss_scores "
                          "ORDER BY cve_id, score_date DESC")
        out = {}
        for r in rows:
            entry = out.setdefault(r["cve_id"], [])
            if len(entry) < 2:
                entry.append(r)
        return out
