"""Value-size bounds (``warded.sql.sizes``) through the guard: values built in one scope
and read in another, recursive CTEs, nested encoders and replacements, and the bound on
copies of the values a query reads. Security reviews: F5 and its follow-up (M1)."""

from __future__ import annotations

import pytest
import sqlglot

from warded.errors import ErrorCode, WardedError
from warded.sql import guard_sql
from warded.sql.functions import ANONYMOUS_ALLOWED
from warded.sql.sizes import MAX_DATA_UNITS, MAX_SIZED_ARGUMENT, oversized_value, tracked_name


def _refusal(sql: str, dialect: str = "duckdb") -> WardedError:
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect=dialect, max_rows=1000)
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED, exc.value.message
    return exc.value


# =========================================================================== refused


@pytest.mark.parametrize(
    "sql",
    [
        # a value built in a CTE, a derived table or a VALUES list keeps its size
        "WITH t AS (SELECT repeat('x', 1000000) AS s) SELECT length(repeat(s, 50)) AS n FROM t",
        "SELECT length(repeat(s, 50)) AS n FROM (SELECT repeat('x', 1000000) AS s) t",
        "SELECT length(repeat(t.s, 2)) AS n FROM (SELECT repeat('x', 600000) AS s) AS t",
        "WITH t(a) AS (SELECT repeat('x', 600000)) SELECT a || a AS b FROM t",
        "WITH t AS (SELECT * FROM (SELECT repeat('x', 600000) AS s)) SELECT s || s FROM t",
        "SELECT a || a FROM (VALUES (repeat('x', 600000))) AS v(a)",
        "SELECT (SELECT max(s) FROM (SELECT repeat('x', 600000) s)) || 'x' || "
        "(SELECT max(s) FROM (SELECT repeat('x', 600000) s)) AS z",
        "SELECT * FROM (SELECT repeat('x', 600000) AS a) v, LATERAL (SELECT v.a || v.a AS b) l",
        "SELECT a FROM (SELECT repeat('x', 600000) a UNION ALL SELECT 'y') ORDER BY a || a",
        "SELECT repeat('x', 600000) AS a, a || a AS b",  # DuckDB lateral column alias
        # a replacement multiplies a column built from literals
        "SELECT length(s) FROM (SELECT replace(s, 'x', 'yyyyyyyyyy') s "
        "FROM (SELECT repeat('x', 1000000) s))",
        "SELECT length(regexp_replace(repeat('x', 100000), '.', 'yyyyyyyyyyyy', 'g')) AS n",
        "SELECT length(array_to_string(string_split(repeat('a,', 400000), ','), "
        "repeat('y', 100))) AS n",
        # doubling through a chain of CTEs
        "WITH a AS (SELECT repeat('x', 1000) s), b AS (SELECT s || s s FROM a), "
        "c AS (SELECT s || s s FROM b), d AS (SELECT s || s s FROM c), "
        "e AS (SELECT s || s s FROM d), f AS (SELECT s || s s FROM e), "
        "g AS (SELECT s || s s FROM f), h AS (SELECT s || s s FROM g), "
        "i AS (SELECT s || s s FROM h), j AS (SELECT s || s s FROM i), "
        "k AS (SELECT s || s s FROM j) SELECT length(s) FROM k",
        # encoders and casts compound when nested
        "SELECT length(hex(hex(hex(hex(hex(repeat('x', 40000))))))) AS n",
        "SELECT length(to_json(to_json(to_json(repeat('x', 30000))::VARCHAR)::VARCHAR)) AS n",
        # a lambda that grows each element of a list
        "SELECT list_transform(['a'], x -> repeat(x, 2000000)) AS l",
        # format widths and literal counts, as before
        "SELECT length(repeat(repeat('x', 1000000), 1000000)) AS n",
        "SELECT length(format('{:>200000000}', 1)) AS n",
    ],
)
def test_values_built_anywhere_are_bounded(sql: str) -> None:
    error = _refusal(sql)
    assert error.details["limit"] == MAX_SIZED_ARGUMENT
    size = error.details["size"]
    assert size is None or (isinstance(size, int) and size > MAX_SIZED_ARGUMENT)


@pytest.mark.parametrize(
    "sql",
    [
        "WITH RECURSIVE r(s, n) AS (SELECT 'x', 0 UNION ALL SELECT s || s, n + 1 FROM r "
        "WHERE n < 24) SELECT max(length(s)) FROM r",
        "WITH RECURSIVE r(s, n) AS (SELECT 'x', 0 UNION ALL SELECT s || 'x', n + 1 FROM r "
        "WHERE n < 24) SELECT max(length(s)) FROM r",
        "WITH RECURSIVE r(s) AS (SELECT 'x' UNION ALL SELECT repeat(s, 2) FROM r) SELECT 1",
        "WITH RECURSIVE r(s) AS (SELECT 'x' UNION ALL SELECT concat(s, s) FROM r) SELECT 1",
        "WITH RECURSIVE r(s) AS (SELECT 'x' UNION ALL SELECT replace(s, 'x', 'xx') FROM r)"
        " SELECT 1",
        "WITH RECURSIVE r(s) AS (SELECT 'x' UNION ALL "
        "SELECT (SELECT max(s) FROM r) || 'x' FROM r) SELECT 1",
        "WITH RECURSIVE r(a, b) AS (SELECT 'x', 'y' UNION ALL SELECT b, a || b FROM r) SELECT 1",
    ],
)
def test_recursive_ctes_that_grow_a_value_have_no_bound(sql: str) -> None:
    error = _refusal(sql)
    assert error.details["size"] is None
    assert "recursive CTE 'r'" in error.message


def test_values_read_from_the_data_cannot_be_multiplied_without_bound() -> None:
    error = _refusal("SELECT length(repeat(name, 1000000)) AS n FROM campaigns")
    assert error.details["data_units"] == 1_000_000
    assert error.details["limit"] == MAX_DATA_UNITS
    _refusal("SELECT replace(name, 'a', name) FROM campaigns")  # data times data
    _refusal("SELECT list_transform(string_split(name, ' '), x -> x || name) FROM campaigns")


def test_string_aggregates_over_windows_are_refused() -> None:
    _refusal("SELECT string_agg(name, ',') OVER (ORDER BY id) AS s FROM campaigns")
    _refusal("SELECT list(name) OVER (PARTITION BY region) AS l FROM campaigns")


def test_sizes_and_formats_must_be_literals() -> None:
    assert _refusal("SELECT repeat(name, id) AS s FROM campaigns").details["size"] is None
    assert _refusal("SELECT lpad(name, id, 'x') AS s FROM campaigns").details["size"] is None
    _refusal("SELECT format(name, 1) AS s FROM campaigns")
    _refusal("SELECT printf('%.*c', 2000000, 'x') AS s", "sqlite")


# =========================================================================== allowed


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        (
            "duckdb",
            "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3)"
            " SELECT n FROM r",
        ),
        (
            "duckdb",
            "WITH RECURSIVE p(id, path) AS (SELECT id, left(name, 100) FROM t UNION ALL"
            " SELECT t.id, left(p.path || '/' || t.name, 200) FROM t JOIN p ON t.parent = p.id)"
            " SELECT * FROM p",
        ),
        (
            "duckdb",
            "WITH RECURSIVE tree(id, name) AS (SELECT id, name FROM t WHERE parent IS NULL"
            " UNION ALL SELECT t.id, t.name FROM t JOIN tree ON t.parent = tree.id)"
            " SELECT * FROM tree",
        ),
        ("duckdb", "SELECT string_agg(name || ' <' || email || '>', ', ' ORDER BY id) FROM c"),
        ("duckdb", "SELECT region, string_agg(DISTINCT channel, ',') FROM campaigns GROUP BY 1"),
        ("duckdb", "SELECT array_to_string(list(name ORDER BY id), ', ') FROM customers"),
        ("duckdb", "SELECT to_json(struct_pack(a := id, b := name, c := channel)) FROM t"),
        ("duckdb", "SELECT regexp_replace(email, '@.*', '') AS u, replace(name, ' ', '_') FROM t"),
        ("duckdb", "SELECT list_transform(string_split(name, ' '), x -> upper(x)) FROM t"),
        ("duckdb", "SELECT concat_ws(', ', a, b, c, d, e, f) AS line FROM t"),
        ("duckdb", "SELECT strftime(order_date, '%Y-%m-%d') || ' ' || status AS s FROM orders"),
        (
            "duckdb",
            "SELECT lpad(CAST(id AS VARCHAR), 4, '0'), printf('%05d', id), "
            "format('{:>6}', channel), repeat('-', 3) FROM campaigns",
        ),
        ("duckdb", "WITH t AS (SELECT repeat('-', 40) AS rule) SELECT rule || name FROM t, c"),
        ("duckdb", "SELECT c FROM customers c LIMIT 2"),
        (
            "sqlite",
            "SELECT strftime('%Y-%m', order_date) AS m, group_concat(status, ',') AS s"
            " FROM orders GROUP BY m",
        ),
        ("sqlite", "SELECT printf('%5s|%-5s', name, name) AS p, substr(name, 1, 3) AS s FROM t"),
    ],
)
def test_ordinary_queries_are_not_bounded_away(dialect: str, sql: str) -> None:
    guard_sql(sql, dialect=dialect, max_rows=1000)


# =========================================================================== coverage


def test_every_allowed_untyped_function_has_a_size_rule() -> None:
    names = set().union(*ANONYMOUS_ALLOWED.values())
    assert sorted(n for n in names if not tracked_name(n)) == []


def test_the_bound_follows_the_binders_cte_scoping() -> None:
    # A CTE's own name in a non-recursive body is the table, not the CTE: a table's column
    # is one value read, so repeating it 999 times is allowed while repeating the CTE's
    # 2,000-character value 999 times is not.
    as_table = "WITH s AS (SELECT repeat(s.x, 999) AS x FROM s) SELECT x FROM s"
    assert oversized_value(sqlglot.parse_one(as_table, read="duckdb"), dialect="duckdb") is None
    as_cte = (
        "WITH s AS (SELECT repeat('y', 2000) AS x), t AS (SELECT repeat(x, 999) AS x FROM s)"
        " SELECT x FROM t"
    )
    found = oversized_value(sqlglot.parse_one(as_cte, read="duckdb"), dialect="duckdb")
    assert found is not None and found.size == 2000 * 999
