"""WP-2: guard, binder and renderer behaviour beyond the pre-written acceptance tests."""

from __future__ import annotations

import hashlib
import sqlite3

import duckdb
import pytest
import sqlglot
from sqlglot import exp

from support.demo_catalog import FakeCatalog
from warded.errors import ErrorCode, WardedError
from warded.ir import BoundQuery, iter_scan_refs
from warded.sql import bind_sql, guard_sql, paginate, render
from warded.sql.dialects import SQLITE_HASH_UDF, hash_text, profile, truncate_time
from warded.types import Address, NamespacePath, RelationKind, TimeGrain


def _guard_code(sql: str, dialect: str = "sqlite", max_rows: int = 1000) -> ErrorCode:
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect=dialect, max_rows=max_rows)
    return exc.value.code


# =========================================================================== guard


@pytest.mark.parametrize(
    ("dialect", "sql", "code"),
    [
        ("duckdb", "SELECT * FROM campaigns FOR UPDATE", ErrorCode.WRITE_DENIED),
        ("sqlite", "EXPLAIN SELECT 1", ErrorCode.WRITE_DENIED),
        ("duckdb", "PIVOT campaigns ON region USING count(*)", ErrorCode.WRITE_DENIED),
        ("duckdb", "DESCRIBE campaigns", ErrorCode.WRITE_DENIED),
        ("sqlite", "SELECT load FROM t", ErrorCode.PARSE_ERROR),
        ("sqlite", "SELECT id FROM t\nUPDATE", ErrorCode.PARSE_ERROR),
        ("sqlite", "SELECT ?", ErrorCode.UNSUPPORTED_SQL),
        ("sqlite", "SELECT * FROM t WHERE id = :id", ErrorCode.UNSUPPORTED_SQL),
        ("duckdb", "SELECT repeat('x', 2000000000) AS s", ErrorCode.LIMIT_EXCEEDED),
        ("sqlite", "SELECT randomblob(5)", ErrorCode.FUNCTION_DENIED),
        ("sqlite", "SELECT warded_sha256('x')", ErrorCode.FUNCTION_DENIED),
        ("duckdb", "SELECT * FROM unnest([1, 2])", ErrorCode.FUNCTION_DENIED),
        ("duckdb", "SELECT range(10)", ErrorCode.FUNCTION_DENIED),
        ("duckdb", "SELECT current_user", ErrorCode.FUNCTION_DENIED),
        ("sqlite", "SELECT * FROM t LIMIT 1.5", ErrorCode.LIMIT_EXCEEDED),
        ("sqlite", "SELECT * FROM t LIMIT 5 OFFSET -1", ErrorCode.LIMIT_EXCEEDED),
        ("sqlite", "SELECT * FROM (SELECT * FROM t LIMIT -1) AS x", ErrorCode.LIMIT_EXCEEDED),
        ("postgres", "SELECT * FROM t FETCH FIRST 5000 ROWS ONLY", ErrorCode.LIMIT_EXCEEDED),
        ("sqlite", "SELECT 1 AS __warded_x", ErrorCode.PARSE_ERROR),
        ("sqlite", "", ErrorCode.PARSE_ERROR),
        ("sqlite", " ; -- nothing", ErrorCode.PARSE_ERROR),
        ("sqlite", "SELECT 'unterminated", ErrorCode.PARSE_ERROR),
        ("sqlite", "SELECT 1\x7f", ErrorCode.PARSE_ERROR),
        ("oracle", "SELECT 1", ErrorCode.CONFIG_INVALID),
    ],
)
def test_more_refusals(dialect: str, sql: str, code: ErrorCode) -> None:
    assert _guard_code(sql, dialect) is code


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        ("sqlite", 'SELECT 1 AS "load", 2 AS "use"'),
        ("sqlite", "SELECT replace(name, 'a', 'b') AS r FROM t"),
        (
            "sqlite",
            "SELECT strftime('%Y-%m', d) AS m, julianday(d) AS j, printf('%d', 1) AS p FROM t",
        ),
        ("duckdb", "SELECT date_trunc('month', d) AS m, now() AS n, strftime(d, '%Y') AS y FROM t"),
        ("duckdb", "SELECT repeat('x', 3) AS s"),
        ("sqlite", "((SELECT 1 AS a))"),
        ("sqlite", "(SELECT 1 AS a) UNION (SELECT 2 AS a)"),
        ("sqlite", "SELECT 1 AS a INTERSECT SELECT 1 AS a EXCEPT SELECT 2 AS a"),
        ("sqlite", "SELECT * FROM t LIMIT 10, 5"),
        ("sqlite", "SELECT a FROM t\t-- tab and comment\r\n"),
        ("sqlite", "SELECT 'é ； ;' AS fullwidth_in_string"),
    ],
)
def test_more_allowed(dialect: str, sql: str) -> None:
    guard_sql(sql, dialect=dialect, max_rows=1000)


def test_values_root_becomes_a_query() -> None:
    ast = guard_sql("VALUES (1, 'a'), (2, 'b')", dialect="duckdb", max_rows=10)
    assert isinstance(ast, exp.Select)
    assert duckdb.connect().execute(render(ast, dialect="duckdb")).fetchall() == [
        (1, "a"),
        (2, "b"),
    ]


def test_multi_statement_position_points_at_second_statement() -> None:
    sql = "SELECT 1; DELETE FROM orders"
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect="sqlite", max_rows=10)
    assert exc.value.position is not None
    assert exc.value.position.start == sql.index("DELETE")


def test_function_denied_names_the_function() -> None:
    with pytest.raises(WardedError) as exc:
        guard_sql("SELECT getenv('HOME')", dialect="duckdb", max_rows=10)
    assert exc.value.details["function"] == "getenv"
    assert exc.value.position is not None and exc.value.position.col == 8


def test_outer_limit_above_max_rows_reports_the_cap() -> None:
    with pytest.raises(WardedError) as exc:
        guard_sql("SELECT * FROM t LIMIT 11", dialect="sqlite", max_rows=10)
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED
    assert exc.value.details["max_rows"] == 10
    guard_sql("SELECT * FROM t LIMIT 10", dialect="sqlite", max_rows=10)


def test_guard_output_regenerates_without_comments() -> None:
    ast = guard_sql("SELECT 1 AS a /* ; DROP TABLE x */ -- tail", dialect="sqlite", max_rows=10)
    sql = render(ast, dialect="sqlite")
    assert "DROP" not in sql and "--" not in sql and "/*" not in sql


# =========================================================================== binder


def everything(_: NamespacePath) -> bool:
    return True


def _bind(sql: str, source: str | None, dialect: str, gate: set[str] | None = None) -> BoundQuery:
    allowed = {"shop", "marketing"} if gate is None else gate
    return bind_sql(
        guard_sql(sql, dialect=dialect, max_rows=1000),
        dialect=dialect,
        catalog=FakeCatalog(),
        pinned_source=source,
        visible=everything,
        source_gate=lambda s: s in allowed,
        input_sql=sql,
    )


def test_bound_query_metadata() -> None:
    bound = _bind(
        "SELECT o.id, o.status FROM orders o JOIN orders o2 ON o2.id = o.id ORDER BY o.id LIMIT 7",
        "shop",
        "sqlite",
    )
    assert list(bound.scans) == ["s1", "s2"]
    assert [s.alias for s in bound.scans.values()] == ["o", "o2"]
    assert bound.has_order_by and bound.user_limit == 7
    assert bound.output_names == ("id", "status")
    assert bound.pinned_source == "shop"
    (requested,) = bound.requested
    assert requested.address == Address("shop", "default", "main", "orders")
    assert requested.kind is RelationKind.TABLE
    assert requested.columns == frozenset({"id", "status"})
    assert bound.input_sql is not None and "orders" in bound.input_sql


def test_recursive_and_nested_cte_scoping() -> None:
    bound = _bind(
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
        "SELECT n FROM r",
        "shop",
        "sqlite",
    )
    assert bound.scans == {}
    # a CTE named like a table is visible only after its definition
    bound = _bind(
        "WITH a AS (SELECT * FROM orders), orders AS (SELECT * FROM a) SELECT * FROM orders",
        "shop",
        "sqlite",
    )
    assert [s.address.relation for s in bound.scans.values()] == ["orders"]


def test_unknown_relation_has_position_and_candidates() -> None:
    sql = "SELECT * FROM order_itemz"
    with pytest.raises(WardedError) as exc:
        _bind(sql, "shop", "sqlite")
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION
    assert exc.value.position is not None and exc.value.position.start == sql.index("order_")
    assert "shop.default.main.order_items" in exc.value.candidates


def test_schema_qualified_columns_are_rewritten_to_the_alias() -> None:
    bound = _bind("SELECT main.orders.id FROM main.orders", "shop", "sqlite")
    (col,) = list(bound.ast.find_all(exp.Column))
    assert col.table == "orders" and not col.args.get("db")


def test_pinned_source_without_sql_access_is_relation_denied() -> None:
    with pytest.raises(WardedError) as exc:
        _bind("SELECT * FROM orders", "shop", "sqlite", gate={"marketing"})
    assert exc.value.code is ErrorCode.RELATION_DENIED


def test_table_column_alias_lists_are_unsupported() -> None:
    with pytest.raises(WardedError) as exc:
        _bind("SELECT a FROM orders AS o(a, b)", "shop", "sqlite")
    assert exc.value.code is ErrorCode.UNSUPPORTED_SQL


def test_semantic_names_are_not_sql_tables() -> None:
    with pytest.raises(WardedError) as exc:
        _bind("SELECT * FROM semantic.commerce.revenue", None, "duckdb")
    assert exc.value.family.value == "RELATION_DENIED"


def test_every_table_becomes_a_scan_reference() -> None:
    bound = _bind(
        "SELECT * FROM campaigns c WHERE c.id IN (SELECT campaign_id FROM ad_spend_daily) "
        "UNION ALL SELECT * FROM marketing.main.campaigns",
        "marketing",
        "duckdb",
    )
    refs = [sid for sid, _ in iter_scan_refs(bound.ast)]
    assert sorted(refs) == sorted(bound.scans) and len(refs) == 3
    names = {t.name for t in bound.ast.find_all(exp.Table)}
    assert names == {f"__warded_{sid}" for sid in refs}


# =========================================================================== render


def test_hash_matches_python_on_duckdb_and_sqlite_udf() -> None:
    q = exp.select(hash_text(exp.Literal.string("a@example.com")).as_("h"))
    expected = hashlib.sha256(b"a@example.com").hexdigest()
    assert duckdb.connect().execute(render(q, dialect="duckdb")).fetchone() == (expected,)
    conn = sqlite3.connect(":memory:")
    conn.create_function(SQLITE_HASH_UDF, 1, lambda v: hashlib.sha256(str(v).encode()).hexdigest())
    assert conn.execute(render(q, dialect="sqlite")).fetchone() == (expected,)


@pytest.mark.parametrize(
    ("dialect", "needle"),
    [
        ("postgres", "ENCODE(SHA256(CONVERT_TO("),
        ("bigquery", "TO_HEX(SHA256("),
        ("mysql", "SHA2("),
        ("snowflake", "SHA2("),
        ("databricks", "SHA2("),
    ],
)
def test_hash_per_dialect(dialect: str, needle: str) -> None:
    sql = render(exp.select(hash_text(exp.column("email")).as_("h")).from_("t"), dialect=dialect)
    assert needle in sql


@pytest.mark.parametrize("dialect", ["postgres", "mysql", "snowflake", "bigquery", "databricks"])
@pytest.mark.parametrize("grain", list(TimeGrain))
def test_truncate_time_renders_everywhere(dialect: str, grain: TimeGrain) -> None:
    sql = render(
        exp.select(truncate_time(exp.column("d"), grain).as_("p")).from_("t"), dialect=dialect
    )
    assert sql.startswith("SELECT ")
    sqlglot.parse_one(sql, read=dialect)


def test_bigquery_weeks_start_on_monday() -> None:
    sql = render(exp.select(truncate_time(exp.column("d"), TimeGrain.WEEK)), dialect="bigquery")
    assert "WEEK(MONDAY)" in sql


def test_truncate_time_on_week_boundaries_sqlite() -> None:
    conn = sqlite3.connect(":memory:")
    for day, monday in [("2026-05-11", "2026-05-11"), ("2026-05-17", "2026-05-11")]:
        q = exp.select(truncate_time(exp.Literal.string(day), TimeGrain.WEEK).as_("p"))
        assert conn.execute(render(q, dialect="sqlite")).fetchone() == (monday,)
    q = exp.select(truncate_time(exp.Literal.string("2026-12-31"), TimeGrain.QUARTER).as_("p"))
    assert conn.execute(render(q, dialect="sqlite")).fetchone() == ("2026-10-01",)


def test_duckdb_date_trunc_written_by_callers_renders_for_sqlite() -> None:
    ast = sqlglot.parse_one("SELECT date_trunc('month', DATE '2026-05-14') AS m", read="duckdb")
    sql = render(ast, dialect="sqlite")
    assert sqlite3.connect(":memory:").execute(sql).fetchone() == ("2026-05-01",)


def test_mysql_full_outer_join_is_unsupported() -> None:
    ast = sqlglot.parse_one("SELECT * FROM a FULL OUTER JOIN b ON a.x = b.x")
    with pytest.raises(WardedError) as exc:
        render(ast, dialect="mysql")
    assert exc.value.code is ErrorCode.UNSUPPORTED_SQL
    assert profile("mysql").supports_null_safe_eq


def test_render_never_returns_comments() -> None:
    ast = sqlglot.parse_one("SELECT 1 AS a /* hello */")
    assert "hello" not in render(ast, dialect="duckdb")


@pytest.mark.parametrize(
    ("sql", "page_size", "offset", "max_rows", "limit", "off"),
    [
        ("SELECT id FROM t", 100, 0, 1000, 101, None),
        ("SELECT id FROM t", 100, 950, 1000, 51, 950),
        ("SELECT id FROM t", 100, 1200, 1000, 0, 1200),
        ("SELECT id FROM t LIMIT 30", 10, 20, 1000, 10, 20),
        ("SELECT id FROM t LIMIT 30", 10, 30, 1000, 0, 30),
        ("SELECT id FROM t LIMIT 5 OFFSET 10", 100, 0, 1000, 5, 10),
        ("SELECT id FROM t UNION SELECT id FROM u ORDER BY id", 5, 5, 1000, 6, 5),
    ],
)
def test_paginate_arithmetic(
    sql: str, page_size: int, offset: int, max_rows: int, limit: int, off: int | None
) -> None:
    paged = paginate(sqlglot.parse_one(sql), page_size=page_size, offset=offset, max_rows=max_rows)
    assert paged.args["limit"].expression.this == str(limit)
    got = paged.args.get("offset")
    assert (got.expression.this if got is not None else None) == (None if off is None else str(off))
