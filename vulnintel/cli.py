"""Command line:  python -m vulnintel.cli sync --days 7
                  python -m vulnintel.cli top --limit 15
                  python -m vulnintel.cli changes
                  python -m vulnintel.cli quality
"""
import argparse
import json

from vulnintel import quality, risk
from vulnintel.db import Database
from vulnintel.sync import sync_all


def main(argv=None):
    p = argparse.ArgumentParser(prog="vulnintel")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="pull NVD, CISA KEV and EPSS")
    s.add_argument("--days", type=int, default=7, help="NVD: CVEs modified in the last N days")
    t = sub.add_parser("top", help="highest-priority CVEs")
    t.add_argument("--limit", type=int, default=15)
    c = sub.add_parser("changes", help="CVEs whose EPSS moved")
    c.add_argument("--min-delta", type=float, default=0.05)
    sub.add_parser("quality", help="data quality report")
    args = p.parse_args(argv)

    db = Database()
    if args.cmd == "sync":
        print(json.dumps(sync_all(db, days=args.days), indent=2))
    elif args.cmd == "top":
        for r in risk.ranked(db, args.limit):
            epss = f"{r['epss']:.3f}" if r["epss"] is not None else "  -  "
            print(f"{r['priority']}  {r['cve_id']:<18} CVSS {r['cvss'] or '-':<4}  EPSS {epss}  {r['reason']}")
    elif args.cmd == "changes":
        for r in risk.epss_changes(db, args.min_delta):
            print(f"{r['cve_id']:<18} {r['from']:.3f} -> {r['to']:.3f}  ({r['delta']:+.3f})  "
                  f"{r['from_date']} -> {r['to_date']}")
    elif args.cmd == "quality":
        print(json.dumps(quality.run_checks(db), indent=2))


if __name__ == "__main__":
    main()
