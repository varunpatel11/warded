"""Value-size bounds (``warded.sql.sizes``) through the guard: values built in one scope
and read in another, recursive CTEs, nested encoders and replacements, and the bound on
copies of the values a query reads. Security reviews: F5 and its follow-up (M1)."""

from __future__ import annotations

import time

import pytest
import sqlglot

from warded.errors import ErrorCode, WardedError
from warded.sql import guard_sql
from warded.sql.functions import ANONYMOUS_ALLOWED, TYPED_ALLOWED
from warded.sql.sizes import (
    MAX_DATA_UNITS,
    MAX_SIZED_ARGUMENT,
    ROWS_PER_GROUP,
    models_class,
    oversized_value,
    tracked_name,
)


def _refusal(sql: str, dialect: str = "duckdb") -> WardedError:
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect=dialect, max_rows=1000)
    assert exc.value.code is ErrorCode.LIMIT_EXCEEDED, exc.value.message
    return exc.value


# =========================================================================== refused


@pytest.mark.parametrize(
    ("sql", "size"),
    [
        # a value built in a CTE, a derived table or a VALUES list keeps its size
        (
            "WITH t AS (SELECT repeat('x', 1000000) AS s) SELECT length(repeat(s, 50)) AS n FROM t",
            50_000_000,
        ),
        ("SELECT length(repeat(s, 50)) AS n FROM (SELECT repeat('x', 1000000) AS s) t", 50_000_000),
        (
            "SELECT length(repeat(t.s, 2)) AS n FROM (SELECT repeat('x', 600000) AS s) AS t",
            1_200_000,
        ),
        ("WITH t(a) AS (SELECT repeat('x', 600000)) SELECT a || a AS b FROM t", 1_200_000),
        (
            "WITH t AS (SELECT * FROM (SELECT repeat('x', 600000) AS s)) SELECT s || s FROM t",
            1_200_000,
        ),
        ("SELECT a || a FROM (VALUES (repeat('x', 600000))) AS v(a)", 1_200_000),
        (
            "SELECT (SELECT max(s) FROM (SELECT repeat('x', 600000) s)) || 'x' || "
            "(SELECT max(s) FROM (SELECT repeat('x', 600000) s)) AS z",
            1_200_001,
        ),
        (
            "SELECT * FROM (SELECT repeat('x', 600000) AS a) v, LATERAL (SELECT v.a || v.a AS b) l",
            1_200_000,
        ),
        (
            "SELECT a FROM (SELECT repeat('x', 600000) a UNION ALL SELECT 'y') ORDER BY a || a",
            1_200_000,
        ),
        ("SELECT repeat('x', 600000) AS a, a || a AS b", 1_200_000),  # DuckDB lateral alias
        # a replacement multiplies a column built from literals
        (
            "SELECT length(s) FROM (SELECT replace(s, 'x', 'yyyyyyyyyy') s "
            "FROM (SELECT repeat('x', 1000000) s))",
            10_000_000,
        ),
        (
            "SELECT length(regexp_replace(repeat('x', 100000), '.', 'yyyyyyyyyyyy', 'g')) AS n",
            1_300_013,
        ),
        (
            "SELECT length(array_to_string(string_split(repeat('a,', 400000), ','), "
            "repeat('y', 100))) AS n",
            80_800_101,
        ),
        # doubling through a chain of CTEs
        (
            "WITH a AS (SELECT repeat('x', 1000) s), b AS (SELECT s || s s FROM a), "
            "c AS (SELECT s || s s FROM b), d AS (SELECT s || s s FROM c), "
            "e AS (SELECT s || s s FROM d), f AS (SELECT s || s s FROM e), "
            "g AS (SELECT s || s s FROM f), h AS (SELECT s || s s FROM g), "
            "i AS (SELECT s || s s FROM h), j AS (SELECT s || s s FROM i), "
            "k AS (SELECT s || s s FROM j) SELECT length(s) FROM k",
            1_024_000,
        ),
        # encoders and casts compound when nested
        ("SELECT length(hex(hex(hex(hex(hex(repeat('x', 40000))))))) AS n", 1_280_000),
        (
            "SELECT length(to_json(to_json(to_json(repeat('x', 30000))::VARCHAR)::VARCHAR)) AS n",
            1_080_000,
        ),
        # a lambda that grows each element of a list
        ("SELECT list_transform(['a'], x -> repeat(x, 2000000)) AS l", 2_000_000),
        # format widths and literal counts, as before
        ("SELECT length(repeat(repeat('x', 1000000), 1000000)) AS n", 1_000_000_000_000),
        # the text, the width and one conversion's room
        ("SELECT length(format('{:>200000000}', 1)) AS n", 13 + 200_000_000 + 400 + 1),
    ],
)
def test_values_built_anywhere_are_bounded(sql: str, size: int) -> None:
    error = _refusal(sql)
    assert error.details["limit"] == MAX_SIZED_ARGUMENT
    assert error.details["size"] == size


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


# =========================================================================== review 3


@pytest.mark.parametrize(
    "sql",
    [
        # an aggregate of an aggregate multiplies by the group size twice (security
        # review 3: a string_agg over a string_agg kept the units of one value read)
        "WITH l1 AS (SELECT string_agg(region) s FROM campaigns),"
        " l2 AS (SELECT string_agg(l1.s) s FROM l1, campaigns) SELECT length(s) FROM l2",
        "SELECT length(s) FROM (SELECT string_agg(s) s FROM (SELECT string_agg(name) s FROM c))",
        "SELECT length(repeat(string_agg(c.name), 1000)) FROM campaigns c",
        "SELECT length(list(l)) FROM (SELECT list(name) AS l FROM c GROUP BY region)",
        # consumed inside the query, not only returned
        "SELECT max(length(s)) FROM (SELECT string_agg(s) s FROM (SELECT string_agg(name) s"
        " FROM c GROUP BY id) GROUP BY 1)",
    ],
)
def test_aggregates_multiply_by_the_rows_of_their_group(sql: str) -> None:
    error = _refusal(sql)
    assert error.details["limit"] == MAX_DATA_UNITS
    assert error.details["data_units"] == ROWS_PER_GROUP * ROWS_PER_GROUP


def test_a_recursive_string_aggregate_has_no_bound() -> None:
    error = _refusal(
        "WITH RECURSIVE r(n, s) AS (SELECT 1, c.region FROM campaigns c WHERE c.id = 1"
        " UNION ALL SELECT r.n + 1, string_agg(r.s) FROM r, (VALUES (1), (2)) v(x)"
        " WHERE r.n < 60 GROUP BY r.n) SELECT max(n), max(length(s)) FROM r"
    )
    assert error.details["data_units"] == ROWS_PER_GROUP * ROWS_PER_GROUP


@pytest.mark.parametrize(
    ("dialect", "sql", "size"),
    [
        # positional arguments and SQLite's ',' and '!' flags carry widths too
        ("sqlite", "SELECT printf('%1$2000000s', 'a') AS s", 11 + 2_000_000 + 400 + 1),
        ("sqlite", "SELECT printf('%,2000000d', 1) AS s", 10 + 2_000_000 + 400 + 1),
        ("sqlite", "SELECT printf('%!.2000000f', 1.5) AS s", 11 + 2_000_000 + 400 + 3),
        ("duckdb", "SELECT printf('%1$2000000s', 'a') AS s", 11 + 2_000_000 + 400 + 1),
        ("duckdb", "SELECT format('{0:>2000000}', 'a') AS s", 12 + 2_000_000 + 400 + 1),
        ("duckdb", "SELECT format('{:*^2000000}', 'a') AS s", 12 + 2_000_000 + 400 + 1),
        # a width of more digits than any bound is refused without parsing it
        ("sqlite", "SELECT printf('%99999999999999999999s', 'a') AS s", None),
    ],
)
def test_format_widths_are_read_in_every_syntax(dialect: str, sql: str, size: int | None) -> None:
    error = _refusal(sql, dialect)
    if size is None:
        assert error.details["size"] > MAX_SIZED_ARGUMENT
    else:
        assert error.details["size"] == size


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        ("sqlite", "SELECT printf('%', 1) AS s"),  # trailing %
        ("sqlite", "SELECT printf('%y', 1) AS s"),  # unknown conversion
        ("sqlite", "SELECT printf('%5l', 1) AS s"),  # length modifier without conversion
        ("duckdb", "SELECT format('{', 1) AS s"),  # unclosed field
        ("duckdb", "SELECT format('}', 1) AS s"),  # unmatched brace
        ("duckdb", "SELECT format('{name}', 1) AS s"),  # named fields are not read
        ("duckdb", "SELECT format('{:%Y-%m}', 1) AS s"),  # chrono specs are not read
    ],
)
def test_a_format_string_the_parser_cannot_read_is_refused(dialect: str, sql: str) -> None:
    error = _refusal(sql, dialect)
    assert error.details["size"] is None
    assert "format string cannot be read" in error.message


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        (
            "sqlite",
            "SELECT printf('%5s|%-5s|%05.2f|%lld|%%|%q|%Q|%w|%z', 'a', 'b', 1.5, 2, 'c',"
            " 'd', 'e', 'f') AS s",
        ),
        ("duckdb", "SELECT printf('%05d %x %e %c', 1, 255, 1.5, 65) AS s"),
        ("duckdb", "SELECT format('{} {:>6} {:<{}} {{}} {0:.2f}', 1, 'a', 'b', 4) AS s"),
    ],
)
def test_ordinary_format_strings_still_pass(dialect: str, sql: str) -> None:
    guard_sql(sql, dialect=dialect, max_rows=1000)


def test_a_function_without_a_size_rule_has_no_bound() -> None:
    # Not reachable from the guard (the allow-list refuses it first), but the size model
    # must refuse on its own rather than guess (security review 3).
    tree = sqlglot.parse_one("SELECT approx_top_k(id, 10) AS t FROM c", read="duckdb")
    found = oversized_value(tree, dialect="duckdb")
    assert found is not None and found.size is None
    assert "not modelled" in found.reason


def test_every_allowed_typed_function_has_a_size_rule() -> None:
    allowed = set().union(*TYPED_ALLOWED.values())
    assert sorted(c.__name__ for c in allowed if not models_class(c)) == []


# =========================================================================== review 4

_LITERAL = "y" * 1000


@pytest.mark.parametrize(
    ("sql", "size"),
    [
        # a lambda that ignores its element still builds its own value once per element:
        # 900,001 elements x 1,000 characters (security review 4, F2)
        (
            f"SELECT len(list_transform(string_split(repeat(',', 900000), ','), x -> '{_LITERAL}'))"
            " AS n",
            900_000 + 900_001 * 1_000,
        ),
        (
            "SELECT len(flatten(list_transform(string_split(repeat(',', 900000), ','),"
            " x -> string_split(repeat(',', 1000), ',')))) AS n",
            900_000 + 900_001 * 1_000,
        ),
        # an element mapped to a literal only when it is empty
        (
            "SELECT list_transform(string_split(repeat(',', 5000), ','),"
            f" x -> CASE WHEN x = '' THEN '{_LITERAL}' ELSE x END) AS l",
            5_000 + 5_001 * 1_000,
        ),
        # empty elements still count: 20,000 empty lists, each mapped to 1,000 characters
        (
            "SELECT list_transform([" + ",".join(["[]"] * 20_000) + f"], x -> '{_LITERAL}') AS l",
            20_000 + 20_001 * 1_000,
        ),
        # flatten: 2,000 splits of one comma hold 4,000 elements, not 2,000
        (
            "SELECT list_transform(flatten([" + ",".join(["string_split(',', ',')"] * 2_000) + "]),"
            f" x -> '{_LITERAL[:400]}') AS l",
            4_001 + 4_002 * 400,
        ),
    ],
)
def test_a_lambda_adds_its_own_value_once_per_element(sql: str, size: int) -> None:
    error = _refusal(sql)
    assert error.details["limit"] == MAX_SIZED_ARGUMENT
    assert error.details["size"] == size


def test_a_list_aggregate_counts_one_element_per_row() -> None:
    error = _refusal(f"SELECT list_transform(list(left(name, 0)), x -> '{_LITERAL}') FROM c")
    # 1,000 rows (the nominal group) of empty strings, each mapped to 1,000 characters
    assert error.details["size"] == ROWS_PER_GROUP + (ROWS_PER_GROUP + 1) * 1_000


@pytest.mark.parametrize(
    "sql",
    [
        f"SELECT len(list_transform(string_split(repeat(',', 900), ','), x -> '{_LITERAL}')) AS n",
        "SELECT list_transform(string_split(name, ' '), x -> x || '!') AS l FROM t",
        "SELECT list_transform(string_split(name, ' '), x -> CAST(x AS INTEGER)) AS l FROM t",
        "SELECT list_transform([1, 2, 3], x -> list_transform([4, 5], y -> x + y)) AS l",
        "SELECT flatten(list_transform(string_split(name, ' '), x -> string_split(x, '-'))) FROM t",
        "SELECT list_concat(string_split(a, ','), string_split(b, ',')) AS l FROM t",
    ],
)
def test_ordinary_lambdas_still_pass(sql: str) -> None:
    guard_sql(sql, dialect="duckdb", max_rows=1000)


def test_nested_lambdas_are_sized_in_linear_time() -> None:
    # Each lambda's body is sized once more to find what it adds for an empty element; a
    # nested lambda reuses its own result, so 30 levels cost ~30 passes, not 2^30.
    core = " || ".join(f"a{i}" for i in range(1, 31)) + " || 'x'"
    for i in range(30, 0, -1):
        core = f"list_transform(string_split(name, ' '), a{i} -> {core})"
    tree = sqlglot.parse_one(f"SELECT {core} AS z FROM t", read="duckdb")
    started = time.monotonic()
    oversized_value(tree, dialect="duckdb")
    assert time.monotonic() - started < 5.0
