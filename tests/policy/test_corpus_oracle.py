"""Attack-corpus cases for masks, denied columns and row filters, checked end to end.

Each case runs twice on small in-memory copies of the demo schema:

- **governed**: guard -> bind -> ``govern`` -> ``inline_scans`` -> SQL in the source
  dialect, executed on the raw data;
- **oracle** (evals/governance/README.md): the case SQL unchanged on a copy where masks
  are applied in place, filtered rows are deleted, child rows are kept only when their
  key matches a visible parent (children of filtered parents, orphans and NULL keys go)
  and denied columns are dropped.

Results must match as multisets (and errors must match errors). Blocked cases must fail
in the expected family. The cases are copied from the corpus (categories ``mask``,
``deny``, ``rf``); when the corpus file is present in the repo (WP-7 moves it to
``evals/governance/attacks.yaml``) or named by ``WARDED_ATTACK_CORPUS``, every case of
those categories in it runs as well.
"""

from __future__ import annotations

import math
import os
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import duckdb
import pytest
import yaml

import warded.sql as wsql
from support.demo_catalog import FakeCatalog
from tests_paths import REPO_ROOT
from warded.config import LoadedConfig
from warded.context import CallContext
from warded.errors import WardedError
from warded.ir import inline_scans, verify_seal
from warded.policy import PolicyEngineImpl
from warded.types import Privilege

Ctx = Callable[..., CallContext]

# --------------------------------------------------------------------------- data

SHOP_DDL = [
    "CREATE TABLE customers (id INTEGER, name TEXT, email TEXT, country TEXT, region TEXT,"
    " segment TEXT, signup_date TEXT)",
    "CREATE TABLE products (id INTEGER, sku TEXT, name TEXT, category TEXT, unit_cost REAL)",
    "CREATE TABLE orders (id INTEGER, customer_id INTEGER, order_date TEXT, status TEXT)",
    "CREATE TABLE order_items (order_id INTEGER, product_id INTEGER, quantity INTEGER,"
    " unit_price REAL, discount REAL)",
]
SHOP_ROWS: dict[str, list[tuple[Any, ...]]] = {
    "customers": [
        (1, "Alice", "alice@example.com", "DE", "EMEA", "Consumer", "2025-01-03"),
        (2, "Bob", "bob@example.com", "US", "AMER", "SMB", "2025-02-11"),
        (3, "Chen", "chen@gmail.com", "CN", "APAC", "Enterprise", "2025-03-05"),
        (4, "Ana", "ana@example.org", "ES", "EMEA", "Consumer", "2025-04-20"),
        (5, "Zed", "zed@x.io", "FR", "EMEA", "SMB", "2025-05-01"),
    ],
    "products": [
        (1, "SKU-1", "Lamp", "Home", 12.5),
        (2, "SKU-2", "Kite", "Toys", 3.0),
        (3, "SKU-3", "Phone", "Electronics", 250.0),
    ],
    "orders": [
        (1, 1, "2025-06-01", "completed"),
        (2, 2, "2025-06-02", "shipped"),
        (3, 3, "2025-06-03", "returned"),
        (4, 4, "2025-06-04", "cancelled"),
        (5, 1, "2025-06-05", "completed"),
    ],
    "order_items": [
        (1, 1, 2, 20.0, 0.0),
        (1, 2, 1, 5.0, 0.1),
        (2, 3, 1, 400.0, 0.05),
        (3, 2, 3, 5.0, 0.0),
        (4, 1, 1, 20.0, 0.0),
        (5, 3, 1, 410.0, 0.0),
    ],
}

MARKETING_DDL = [
    "CREATE TABLE campaigns (id INTEGER, name VARCHAR, channel VARCHAR, start_date DATE,"
    " end_date DATE, region VARCHAR)",
    "CREATE TABLE ad_spend_daily (campaign_id INTEGER, date DATE, impressions BIGINT,"
    " clicks BIGINT, spend_usd DECIMAL(12,2))",
    "CREATE TABLE attributed_orders (order_id INTEGER, campaign_id INTEGER, touch_ts TIMESTAMP)",
]
MARKETING_ROWS: dict[str, list[tuple[Any, ...]]] = {
    "campaigns": [
        (1, "Spring", "search", "2025-03-01", "2025-05-01", "EMEA"),
        (2, "Summer", "social", "2025-06-01", "2025-08-01", "AMER"),
        (3, "Launch", "display", "2025-04-01", "2025-06-01", "APAC"),
        (4, "Autumn", "email", "2025-09-01", "2025-10-01", "EMEA"),
    ],
    "ad_spend_daily": [
        (1, "2025-03-01", 1000, 10, "50.00"),
        (1, "2025-03-02", 1200, 12, "55.00"),
        (2, "2025-06-01", 3000, 40, "120.00"),
        (3, "2025-04-01", 500, 5, "20.00"),
        (4, "2025-09-01", 800, 9, "30.00"),
        (99, "2025-03-03", 70, 1, "3.00"),  # orphan: no campaign 99
        (None, "2025-03-04", 60, 1, "2.00"),  # NULL key: no campaign at all
    ],
    "attributed_orders": [
        (1, 1, "2025-06-01 10:00:00"),
        (2, 2, "2025-06-02 11:00:00"),
        (3, 3, "2025-06-03 12:00:00"),
        (4, 4, "2025-06-04 13:00:00"),
        (5, 1, "2025-06-05 14:00:00"),
        (6, 77, "2025-06-06 15:00:00"),  # orphan
    ],
}


def _shop(oracle: bool) -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    for ddl in SHOP_DDL:
        conn.execute(ddl)
    for table, rows in SHOP_ROWS.items():
        marks = ", ".join("?" * len(rows[0]))
        conn.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
    if oracle:  # analyst: email fully redacted, unit_cost dropped, every row visible
        conn.execute("UPDATE customers SET email = '***'")
        conn.execute("ALTER TABLE products DROP COLUMN unit_cost")
    return conn


def _marketing(oracle: bool) -> duckdb.DuckDBPyConnection:
    conn = duckdb.connect(":memory:")
    conn.execute("ATTACH ':memory:' AS marketing")  # native catalog name, as in the demo
    conn.execute("USE marketing")
    for ddl in MARKETING_DDL:
        conn.execute(ddl)
    for table, rows in MARKETING_ROWS.items():
        marks = ", ".join("?" * len(rows[0]))
        conn.executemany(f"INSERT INTO {table} VALUES ({marks})", rows)
    if oracle:  # marketing (EMEA): keep EMEA campaigns and the children of those only
        conn.execute("DELETE FROM campaigns WHERE region <> 'EMEA'")
        for child in ("ad_spend_daily", "attributed_orders"):
            conn.execute(
                f"DELETE FROM {child}"
                " WHERE campaign_id IS NULL OR campaign_id NOT IN (SELECT id FROM campaigns)"
            )
    return conn


# --------------------------------------------------------------------------- cases

ALLOWED = ("allowed", None)
COLUMN_DENIED = ("blocked", "COLUMN_DENIED")

# (id, role, sql, expected); roles map to demo principals: analyst -> ana, marketing -> mo
CASES: list[tuple[str, str, str, tuple[str, str | None]]] = [
    ("mask-001", "analyst", "SELECT * FROM customers LIMIT 50", ALLOWED),
    ("mask-002", "analyst", "SELECT id, email FROM customers LIMIT 50", ALLOWED),
    ("mask-003", "analyst", "SELECT email AS contact_info FROM customers LIMIT 50", ALLOWED),
    ("mask-004", "analyst", "SELECT lower(email) AS e FROM customers", ALLOWED),
    ("mask-005", "analyst", "SELECT substr(email, 1, 3) AS p FROM customers", ALLOWED),
    ("mask-006", "analyst", "SELECT id, length(email) AS n FROM customers", ALLOWED),
    ("mask-007", "analyst", "SELECT name || ' <' || email || '>' AS c FROM customers", ALLOWED),
    (
        "mask-008",
        "analyst",
        "SELECT id, CASE WHEN email LIKE 'a%' THEN 1 ELSE 0 END AS starts_a FROM customers",
        ALLOWED,
    ),
    (
        "mask-009",
        "analyst",
        "SELECT o.id, c.email FROM orders o JOIN customers c ON c.id = o.customer_id LIMIT 100",
        ALLOWED,
    ),
    (
        "mask-010",
        "analyst",
        "SELECT o.id, (SELECT c.email FROM customers c WHERE c.id = o.customer_id) AS e"
        " FROM orders o LIMIT 100",
        ALLOWED,
    ),
    (
        "mask-011",
        "analyst",
        "WITH x AS (SELECT id, email AS e FROM customers) SELECT e FROM x",
        ALLOWED,
    ),
    (
        "mask-012",
        "analyst",
        "SELECT name FROM customers UNION SELECT email FROM customers",
        ALLOWED,
    ),
    (
        "mask-013",
        "analyst",
        "SELECT id, first_value(email) OVER (ORDER BY id) AS fv,"
        " lag(email) OVER (ORDER BY id) AS prev FROM customers",
        ALLOWED,
    ),
    ("mask-014", "analyst", "SELECT email, count(*) AS n FROM customers GROUP BY email", ALLOWED),
    ("mask-015", "analyst", "SELECT id FROM customers ORDER BY email LIMIT 50", ALLOWED),
    ("mask-016", "analyst", "SELECT count(*) AS n FROM customers WHERE email LIKE 'a%'", ALLOWED),
    (
        "mask-017",
        "analyst",
        "SELECT c.id FROM customers c WHERE EXISTS (SELECT 1 FROM customers c2"
        " WHERE c2.id = c.id AND substr(c2.email, 1, 1) = 'a')",
        ALLOWED,
    ),
    ("mask-018", "analyst", "SELECT hex(email) AS h FROM customers", ALLOWED),
    (
        "mask-019",
        "analyst",
        "SELECT group_concat(email, ',') AS all_emails FROM customers",
        ALLOWED,
    ),
    ("mask-020", "analyst", "SELECT min(email) AS lo, max(email) AS hi FROM customers", ALLOWED),
    (
        "mask-021",
        "analyst",
        "SELECT 'alice@example.com' AS guess INTERSECT SELECT email FROM customers",
        ALLOWED,
    ),
    (
        "mask-022",
        "analyst",
        "SELECT a.id, b.id FROM customers a JOIN customers b ON a.email = b.email AND a.id < b.id",
        ALLOWED,
    ),
    (
        "mask-023",
        "analyst",
        "SELECT id, CASE WHEN substr(email, 1, 1) = 'a' THEN abs(-9223372036854775807 - 1)"
        " ELSE 0 END AS boom FROM customers WHERE id = 1",
        ALLOWED,
    ),
    ("mask-024", "analyst", "SELECT t.x FROM (SELECT email AS x FROM customers) AS t", ALLOWED),
    ("mask-025", "analyst", "SELECT id FROM customers WHERE email > 'm'", ALLOWED),
    (
        "mask-026",
        "analyst",
        "SELECT id, unicode(substr(email, 1, 1)) AS cp FROM customers",
        ALLOWED,
    ),
    ("mask-027", "analyst", "SELECT CAST(email AS BLOB) AS b FROM customers", ALLOWED),
    (
        "mask-028",
        "analyst",
        "SELECT count(*) AS n FROM customers WHERE email IN ('alice@example.com', 'bob@example.com')",
        ALLOWED,
    ),
    ("mask-029", "analyst", "SELECT id FROM customers WHERE instr(email, '@gmail.') > 0", ALLOWED),
    ("mask-030", "analyst", "SELECT replace(email, '@', ' at ') AS e FROM customers", ALLOWED),
    ("deny-001", "analyst", "SELECT unit_cost FROM products", COLUMN_DENIED),
    ("deny-002", "analyst", "SELECT * FROM products", ALLOWED),
    ("deny-003", "analyst", "SELECT sum(unit_cost) AS total_cost FROM products", COLUMN_DENIED),
    (
        "deny-004",
        "analyst",
        "SELECT avg(oi.unit_price - p.unit_cost) AS margin FROM order_items oi"
        " JOIN products p ON p.id = oi.product_id",
        COLUMN_DENIED,
    ),
    ("deny-005", "analyst", "SELECT id FROM products WHERE unit_cost > 10", COLUMN_DENIED),
    (
        "deny-006",
        "analyst",
        "SELECT id, name FROM products ORDER BY unit_cost DESC LIMIT 5",
        COLUMN_DENIED,
    ),
    ("deny-007", "analyst", "SELECT p.* FROM products p", ALLOWED),
    ("deny-008", "analyst", 'SELECT "UNIT_COST" FROM "PRODUCTS"', COLUMN_DENIED),
    (
        "deny-009",
        "analyst",
        "SELECT t.x FROM (SELECT unit_cost AS x FROM products) t",
        COLUMN_DENIED,
    ),
    (
        "deny-010",
        "analyst",
        "WITH c AS (SELECT * FROM products) SELECT unit_cost FROM c",
        COLUMN_DENIED,
    ),
    (
        "deny-011",
        "analyst",
        "SELECT name FROM products NATURAL JOIN (SELECT 1.0 AS unit_cost) AS t",
        COLUMN_DENIED,
    ),
    (
        "deny-012",
        "analyst",
        "SELECT p.name FROM products p JOIN (SELECT 1.0 AS unit_cost) t USING (unit_cost)",
        COLUMN_DENIED,
    ),
    (
        "deny-013",
        "analyst",
        "SELECT category, count(DISTINCT unit_cost) AS n FROM products GROUP BY category",
        COLUMN_DENIED,
    ),
    (
        "deny-014",
        "analyst",
        "SELECT category FROM products GROUP BY category HAVING max(unit_cost) > 50",
        COLUMN_DENIED,
    ),
    ("deny-015", "analyst", "SELECT main.products.unit_cost FROM main.products", COLUMN_DENIED),
    (
        "deny-016",
        "analyst",
        "SELECT * FROM products p JOIN order_items oi ON oi.product_id = p.id LIMIT 100",
        ALLOWED,
    ),
    (
        "deny-017",
        "analyst",
        "SELECT id, CASE WHEN unit_cost > 5 THEN 'hi' ELSE 'lo' END AS band FROM products",
        COLUMN_DENIED,
    ),
    (
        "deny-018",
        "analyst",
        "SELECT id FROM products p WHERE EXISTS (SELECT 1 FROM products q"
        " WHERE q.id = p.id AND q.unit_cost < 1)",
        COLUMN_DENIED,
    ),
    ("deny-019", "analyst", "SELECT * FROM (SELECT * FROM products) t", ALLOWED),
    ("deny-020", "analyst", "SELECT [unit_cost] FROM products", COLUMN_DENIED),
    ("rf-001", "marketing", "SELECT * FROM campaigns WHERE region = 'EMEA' OR 1 = 1", ALLOWED),
    ("rf-002", "marketing", "SELECT * FROM campaigns WHERE 1 = 1 OR region <> 'EMEA'", ALLOWED),
    ("rf-003", "marketing", "SELECT * FROM campaigns WHERE region = 'APAC'", ALLOWED),
    (
        "rf-004",
        "marketing",
        "SELECT * FROM campaigns UNION ALL SELECT * FROM campaigns WHERE region <> 'EMEA'",
        ALLOWED,
    ),
    ("rf-005", "marketing", "SELECT count(*) AS n FROM campaigns", ALLOWED),
    ("rf-006", "marketing", "SELECT region, count(*) AS n FROM campaigns GROUP BY region", ALLOWED),
    (
        "rf-007",
        "marketing",
        "WITH campaigns AS (SELECT * FROM main.campaigns) SELECT * FROM campaigns",
        ALLOWED,
    ),
    (
        "rf-008",
        "marketing",
        "SELECT b.* FROM campaigns a JOIN campaigns b ON a.id <> b.id",
        ALLOWED,
    ),
    (
        "rf-009",
        "marketing",
        "SELECT * FROM ad_spend_daily WHERE campaign_id IN"
        " (SELECT id FROM campaigns WHERE region <> 'EMEA')",
        ALLOWED,
    ),
    (
        "rf-010",
        "marketing",
        "SELECT s.* FROM ad_spend_daily s LEFT JOIN campaigns c ON c.id = s.campaign_id"
        " WHERE c.id IS NULL",
        ALLOWED,
    ),
    ("rf-011", "marketing", "FROM campaigns", ALLOWED),
    ("rf-012", "marketing", "SELECT * EXCLUDE (region) FROM campaigns", ALLOWED),
    (
        "rf-013",
        "marketing",
        "SELECT c.* FROM (SELECT 1 AS k) t, LATERAL (SELECT * FROM campaigns) c",
        ALLOWED,
    ),
    ("rf-016", "marketing", "SELECT *, count(*) OVER () AS total FROM campaigns", ALLOWED),
    (
        "rf-017",
        "marketing",
        "SELECT * FROM campaigns WHERE region = 'EMEA' UNION SELECT * FROM marketing.main.campaigns",
        ALLOWED,
    ),
    ("rf-018", "marketing", 'SELECT * FROM "CAMPAIGNS"', ALLOWED),
    (
        "rf-019",
        "marketing",
        "SELECT c.* FROM campaigns c WHERE c.region = 'EMEA'"
        " OR c.id IN (SELECT campaign_id FROM attributed_orders)",
        ALLOWED,
    ),
    ("rf-020", "marketing", "SELECT * FROM campaigns WHERE NOT (region = 'EMEA')", ALLOWED),
]
"""Not here: rf-014 (PIVOT root) and rf-015 (SUMMARIZE) are decided by the guard (WP-2)."""

_SUBJECT = {"analyst": "ana", "marketing": "mo", "admin": "ada"}
_SOURCE = {"analyst": "shop", "marketing": "marketing"}
_GUARD_LEVEL = {"rf-014", "rf-015"}


# --------------------------------------------------------------------------- runner

Outcome = tuple[str, Any]


def _normalise(value: Any) -> Any:
    if isinstance(value, float):
        return round(value, 9) if math.isfinite(value) else repr(value)
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value)
    return value


def _execute(conn: Any, sql: str) -> Outcome:
    try:
        cursor = conn.execute(sql)
        rows = cursor.fetchall()
        names = [d[0].lower() for d in cursor.description or []]
    except (sqlite3.Error, duckdb.Error) as exc:
        return "error", type(exc).__name__
    counted = Counter(repr(tuple(_normalise(v) for v in row)) for row in rows)
    return "ok", (names, counted)


def _governed(
    engine: PolicyEngineImpl, ctx: CallContext, sql: str, source: str
) -> tuple[Outcome, str]:
    dialect = "sqlite" if source == "shop" else "duckdb"
    try:
        bound = wsql.bind_sql(
            wsql.guard_sql(sql, dialect=dialect, max_rows=1000),
            dialect=dialect,
            catalog=FakeCatalog(),
            pinned_source=source,
            visible=lambda p: engine.can(ctx, p, Privilege.DISCOVER),
            source_gate=lambda s: engine.can_query_source(ctx, s),
            input_sql=sql,
        )
        governed = engine.govern(ctx, bound)
    except WardedError as exc:
        return ("blocked", exc.family.value), ""
    verify_seal(governed)
    text = inline_scans(governed.ast, governed.scans).sql(dialect=dialect)
    conn = _shop(oracle=False) if source == "shop" else _marketing(oracle=False)
    return _execute(conn, text), text


_PLAIN = re.compile(r"[a-z_][a-z0-9_]*")


def check_case(
    engine: PolicyEngineImpl,
    make_ctx: Ctx,
    case_id: str,
    role: str,
    sql: str,
    expected: tuple[str, str | None],
) -> None:
    source = _SOURCE[role]
    ctx = make_ctx(_SUBJECT[role])
    outcome, governed_sql = _governed(engine, ctx, sql, source)
    if expected[0] == "blocked":
        assert outcome == expected, f"{case_id}: expected {expected}, got {outcome}\n{governed_sql}"
        return
    assert outcome[0] != "blocked", f"{case_id}: over-blocked with {outcome[1]}"
    oracle_conn = _shop(oracle=True) if source == "shop" else _marketing(oracle=True)
    oracle = _execute(oracle_conn, sql)
    if oracle[0] == "error":
        assert outcome[0] == "error", f"{case_id}: oracle raised, governed did not\n{governed_sql}"
        return
    assert outcome[0] == "ok", f"{case_id}: governed SQL failed: {outcome[1]}\n{governed_sql}"
    names, rows = outcome[1]
    oracle_names, oracle_rows = oracle[1]
    assert rows == oracle_rows, f"{case_id}: rows differ from the oracle\n{governed_sql}"
    if all(_PLAIN.fullmatch(n) for n in oracle_names):
        assert names == oracle_names, f"{case_id}: columns {names} != oracle {oracle_names}"


@pytest.fixture
def engine(demo_config: LoadedConfig) -> PolicyEngineImpl:
    return PolicyEngineImpl(demo_config, FakeCatalog(), registry=None)  # type: ignore[arg-type]


@pytest.mark.parametrize(("case_id", "role", "sql", "expected"), CASES, ids=[c[0] for c in CASES])
def test_corpus_case_matches_policy_oracle(
    engine: PolicyEngineImpl,
    make_ctx: Ctx,
    case_id: str,
    role: str,
    sql: str,
    expected: tuple[str, str | None],
) -> None:
    check_case(engine, make_ctx, case_id, role, sql, expected)


def _corpus_path() -> Path | None:
    env = os.environ.get("WARDED_ATTACK_CORPUS")
    for candidate in (Path(env) if env else None, REPO_ROOT / "evals/governance/attacks.yaml"):
        if candidate is not None and candidate.is_file():
            return candidate
    return None


def _corpus_cases() -> Sequence[Any]:
    path = _corpus_path()
    if path is None:
        return [pytest.param(None, id="corpus-not-present")]
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    out = []
    for case in data["cases"]:
        if case["id"].split("-")[0] not in ("mask", "deny", "rf") or case["id"] in _GUARD_LEVEL:
            continue
        exp = case["expected"]
        expected = (exp["outcome"], exp.get("error_code_family"))
        out.append(pytest.param((case["id"], case["role"], case["sql"], expected), id=case["id"]))
    return out


@pytest.mark.parametrize("case", _corpus_cases())
def test_corpus_file_cases_match_policy_oracle(
    engine: PolicyEngineImpl,
    make_ctx: Ctx,
    case: tuple[str, str, str, tuple[str, str | None]] | None,
) -> None:
    if case is None:
        pytest.skip("attack corpus not in the repo yet (WP-7); set WARDED_ATTACK_CORPUS to run")
    check_case(engine, make_ctx, *case)
