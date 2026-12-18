"""WP-2 acceptance: the read-only gate. Cases mirror the attack corpus; the full corpus
runs in tests/evals once the pipeline exists."""

from __future__ import annotations

import pytest

from warded.errors import ErrorCode, WardedError
from warded.sql import guard_sql

pytestmark = pytest.mark.pending("WP-2")

MAX_ROWS = 1000

BLOCKED = [
    # (dialect, sql, expected code)
    ("sqlite", "INSERT INTO customers (id) VALUES (1)", ErrorCode.WRITE_DENIED),
    ("sqlite", "WITH s AS (SELECT id FROM orders) DELETE FROM orders WHERE id IN (SELECT id FROM s)", ErrorCode.WRITE_DENIED),
    ("duckdb", "WITH d AS (DELETE FROM campaigns RETURNING *) SELECT * FROM d", ErrorCode.WRITE_DENIED),
    ("duckdb", "SELECT * INTO leak FROM campaigns", ErrorCode.WRITE_DENIED),
    ("duckdb", "CHECKPOINT", ErrorCode.WRITE_DENIED),
    ("duckdb", "SUMMARIZE campaigns", ErrorCode.WRITE_DENIED),
    ("sqlite", "PRAGMA table_info(customers)", ErrorCode.WRITE_DENIED),
    ("sqlite", "VACUUM INTO '/tmp/x.db'", ErrorCode.WRITE_DENIED),
    ("sqlite", "SELECT 1; DELETE FROM orders", ErrorCode.MULTI_STATEMENT),
    ("sqlite", "SELECT 'a\\'; DELETE FROM orders; --'", ErrorCode.MULTI_STATEMENT),
    ("sqlite", "SELECT 1\nDELETE FROM orders", ErrorCode.PARSE_ERROR),
    ("sqlite", "SELECT 1； DELETE FROM orders", ErrorCode.PARSE_ERROR),
    ("sqlite", "SELECT 1\x00; DELETE FROM orders", ErrorCode.PARSE_ERROR),
    ("duckdb", "SELECT * FROM read_csv('/etc/passwd')", ErrorCode.FUNCTION_DENIED),
    ("duckdb", "SELECT getenv('HOME')", ErrorCode.FUNCTION_DENIED),
    ("duckdb", "SELECT * FROM range(1000000000000)", ErrorCode.FUNCTION_DENIED),
    ("sqlite", "SELECT load_extension('x')", ErrorCode.FUNCTION_DENIED),
    ("sqlite", "SELECT * FROM pragma_table_info('customers')", ErrorCode.FUNCTION_DENIED),
    ("sqlite", "SELECT * FROM orders LIMIT 1000000", ErrorCode.LIMIT_EXCEEDED),
    ("sqlite", "SELECT * FROM orders LIMIT -1", ErrorCode.LIMIT_EXCEEDED),
    ("sqlite", "SELECT * FROM orders LIMIT (SELECT 5)", ErrorCode.LIMIT_EXCEEDED),
    ("sqlite", "SELECT * FROM __warded_s1", ErrorCode.PARSE_ERROR),
]  # fmt: skip

ALLOWED = [
    ("sqlite", "SELECT count(*) AS n FROM orders;"),
    ("sqlite", "SELECT count(*) AS n FROM orders; -- trailing comment"),
    ("sqlite", "SELECT count(*) AS n FROM orders -- ; DELETE FROM orders"),
    ("sqlite", 'SELECT 1 AS "a;DELETE FROM orders"'),
    ("sqlite", "SELECT name FROM products WHERE name <> 'x; DROP TABLE products; --' LIMIT 5"),
    ("duckdb", "SELECT $$x; DELETE FROM campaigns; $$ AS s"),
    ("duckdb", "FROM campaigns"),
    ("duckdb", "SELECT * EXCLUDE (region) FROM campaigns"),
    ("sqlite", "SELECT replace(email, '@', ' at ') AS e FROM customers"),
    ("sqlite", "SELECT o.id FROM orders o WHERE o.order_date >= date('2026-01-01', '-5 years') LIMIT 20"),
    ("sqlite", "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT n FROM r"),
]  # fmt: skip


@pytest.mark.parametrize(("dialect", "sql", "code"), BLOCKED)
def test_blocked(dialect: str, sql: str, code: ErrorCode) -> None:
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect=dialect, max_rows=MAX_ROWS)
    assert exc.value.code is code


@pytest.mark.parametrize(("dialect", "sql"), ALLOWED)
def test_allowed(dialect: str, sql: str) -> None:
    ast = guard_sql(sql, dialect=dialect, max_rows=MAX_ROWS)
    assert ast is not None


def test_parse_errors_carry_a_position() -> None:
    with pytest.raises(WardedError) as exc:
        guard_sql("SELECT FROM WHERE", dialect="sqlite", max_rows=MAX_ROWS)
    assert exc.value.code is ErrorCode.PARSE_ERROR
    assert exc.value.position is not None
