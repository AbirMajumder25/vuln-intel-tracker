# Vulnerability Intelligence Tracker

Collects public vulnerability data from **NVD**, **CISA KEV** and **FIRST EPSS**, keeps a daily **EPSS history**,
ranks CVEs with simple, explainable rules and **checks the data quality** before anyone relies on it.

**Stack:** Python · PostgreSQL (SQLite for tests) · FastAPI · requests · Docker Compose · unittest

## Sources

| Source | What it adds | How it is fetched |
|---|---|---|
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVE details and CVSS score (v4.0 → v3.1 → v3.0 → v2, NVD primary score first) | CVEs modified in the last *N* days, paged 2,000 at a time, split into ≤120-day windows, paused to respect the rate limit (5 requests / 30 s without a key; set `NVD_API_KEY` for more) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities known to be exploited, incl. ransomware use | Full JSON feed; the declared `count` is checked against the entries and duplicates are dropped |
| [FIRST EPSS](https://www.first.org/epss/) | Daily probability of exploitation in the next 30 days | Batches of 100 CVEs; every day's score is stored, so changes over time can be tracked |

## Priorities

| Priority | Rule |
|---|---|
| **P1** | listed in CISA KEV (known exploited) |
| **P2** | EPSS ≥ 0.10, or CVSS ≥ 9.0 with EPSS ≥ 0.01 |
| **P3** | CVSS ≥ 7.0 |
| **P4** | everything else; CVEs with no CVSS and no EPSS yet are P4 and labelled "not scored yet" |

Every result carries the reason, so a priority can always be explained.

## Data quality checks (`/quality`)

- EPSS values and percentiles within 0–1, CVSS within 0–10
- share of CVEs still without a CVSS score (NVD often scores new CVEs later)
- tracked CVEs without any EPSS score
- freshness: each source synced within the last 26 hours
- KEV feed: declared count matches the entries (checked on import)

## Example (test data)

Output on the sample data in `tests/fixtures` after two daily syncs. The CVE IDs `CVE-2099-xxxx` are made up for testing.

```
$ python -m vulnintel.cli top
P1  CVE-2099-0100    CVSS -     EPSS 0.940  listed in CISA KEV (known exploited)
P1  CVE-2099-0002    CVSS 7.5   EPSS 0.240  listed in CISA KEV (known exploited)
P2  CVE-2099-0001    CVSS 9.8   EPSS 0.150  EPSS 0.15 >= 0.1
P2  CVE-2099-0004    CVSS 9.3   EPSS 0.021  critical CVSS 9.3 and EPSS 0.021
P4  CVE-2099-0003    CVSS 5.3   EPSS 0.001  low CVSS and low exploit probability
P4  CVE-2099-0005    CVSS -     EPSS   -    not scored yet (no CVSS, no EPSS): review once scored

$ python -m vulnintel.cli changes
CVE-2099-0001    0.004 -> 0.150  (+0.146)  2026-12-28 -> 2026-12-29
```

## Run it

```bash
python -m venv .venv
.venv\Scripts\activate                 # Windows   (macOS/Linux: source .venv/bin/activate)
pip install -r requirements.txt

python -m vulnintel.cli sync --days 7  # pulls live data (SQLite file vulnintel.db by default)
python -m vulnintel.cli top
python -m vulnintel.cli changes        # needs syncs on at least two days
python -m vulnintel.cli quality
uvicorn vulnintel.api:app --reload     # then open http://127.0.0.1:8000/docs

python -m unittest discover -s tests -t . -v
```

### With PostgreSQL (Docker Compose)

```bash
docker compose up -d --build
docker compose exec api python -m vulnintel.cli sync --days 7
```

Set `DATABASE_URL=postgresql://user:password@host:5432/db` to use any other PostgreSQL server.

## API

| Method | Path | Returns |
|---|---|---|
| GET | `/health` | row counts per table |
| GET | `/cves/{cve_id}` | CVE details, KEV entry, EPSS history, priority and reason |
| GET | `/top?limit=20` | highest-priority CVEs |
| GET | `/changes/epss?min_delta=0.05` | CVEs whose EPSS moved between their last two scores |
| GET | `/kev/new?since=YYYY-MM-DD` | CVEs added to CISA KEV since a date |
| GET | `/quality` | data quality report |

## Project structure

```
vulnintel/   db.py · sync.py · risk.py · quality.py · api.py · cli.py
vulnintel/sources/   nvd.py · kev.py · epss.py · http.py (retries)
tests/       test_sources.py · test_tracking.py · test_api.py · fixtures/ (sample feeds)
```

## Author

Abir Majumder - M.Sc. Web Engineering student, Technische Universität Chemnitz ·
[GitHub](https://github.com/AbirMajumder25) · [LinkedIn](https://www.linkedin.com/in/abir-majumder-633591213/)

License: MIT. Data belongs to its publishers (NIST NVD, CISA, FIRST); this tool only downloads their public feeds.

This product uses the NVD API but is not endorsed or certified by the NVD.
