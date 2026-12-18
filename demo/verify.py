# /// script
# requires-python = ">=3.11"
# dependencies = ["duckdb>=1.0", "pyyaml>=6"]
# ///
"""Re-run every reference SQL in expected/semantic_cases.yaml and assert exact equality.

Run after generate.py:  uv run verify.py
Exit code 0 = all cases match; 1 = at least one mismatch.

Dialects:
  sqlite            - runs against data/shop.sqlite (read-only)
  duckdb            - runs against data/marketing.duckdb (read-only)
  duckdb_federated  - in-memory DuckDB with marketing.duckdb attached as `marketing`
                      and shop.sqlite attached as `shop` (DuckDB sqlite extension)
Cases with `expected.error` have no SQL: the semantic layer must refuse them.
"""

from __future__ import annotations

import datetime as dt
import decimal
import sqlite3
import sys
from pathlib import Path

import duckdb
import yaml

ROOT = Path(__file__).resolve().parent
SHOP = ROOT / "data" / "shop.sqlite"
MKT = ROOT / "data" / "marketing.duckdb"
CASES = ROOT / "expected" / "semantic_cases.yaml"


def _norm(v):
    if isinstance(v, decimal.Decimal):
        return float(v)
    if isinstance(v, (dt.datetime, dt.date)):
        return v.isoformat()
    return v


def run_sql(dialect: str, sql: str):
    """Return (columns, rows) with values normalised to YAML-safe scalars."""
    if dialect == "sqlite":
        con = sqlite3.connect(f"file:{SHOP}?mode=ro", uri=True)
        try:
            cur = con.execute(sql)
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
        finally:
            con.close()
    elif dialect in ("duckdb", "duckdb_federated"):
        if dialect == "duckdb":
            con = duckdb.connect(str(MKT), read_only=True)
        else:
            con = duckdb.connect()
            con.execute("INSTALL sqlite; LOAD sqlite;")
            con.execute(f"ATTACH '{MKT}' AS marketing (READ_ONLY)")
            con.execute(f"ATTACH '{SHOP}' AS shop (TYPE sqlite, READ_ONLY)")
        try:
            con.execute("SET threads = 1")  # deterministic float summation order
            cur = con.execute(sql)
            cols = [d[0] for d in cur.description]
            rows = cur.fetchall()
        finally:
            con.close()
    else:
        raise ValueError(f"unknown dialect {dialect!r}")
    return cols, [[_norm(v) for v in r] for r in rows]


def main() -> int:
    doc = yaml.safe_load(CASES.read_text())
    cases = doc["cases"]
    failures = 0
    for case in cases:
        cid = case["id"]
        exp = case["expected"]
        if "error" in exp:
            ok = case.get("reference_sql") is None
            print(f"{'PASS' if ok else 'FAIL'} {cid}: expects refusal ({exp['error']})")
            failures += not ok
            continue
        cols, rows = run_sql(case["dialect"], case["reference_sql"])
        problems = []
        if cols != exp["columns"]:
            problems.append(f"columns {cols} != {exp['columns']}")
        if rows != exp["rows"]:
            problems.append(f"rows differ (got {len(rows)}, expected {len(exp['rows'])})")
            for i, (g, e) in enumerate(zip(rows, exp["rows"], strict=False)):
                if g != e:
                    problems.append(f"  first diff at row {i}: got {g} expected {e}")
                    break
        if exp.get("row_count") != len(exp["rows"]):
            problems.append("row_count does not match rows")
        print(f"{'FAIL' if problems else 'PASS'} {cid}: {len(rows)} row(s)")
        for p in problems:
            print(f"    {p}")
        failures += bool(problems)
    print(f"\n{len(cases) - failures}/{len(cases)} cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
