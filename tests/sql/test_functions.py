"""The function allow-list is default-deny (security review 3): a typed SQLGlot function is
allowed only when its class is reviewed for the dialect, and rendered backend SQL is
checked again for row generators and table functions."""

from __future__ import annotations

import pytest
from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.sql import guard_sql
from warded.sql.functions import TYPED_ALLOWED, check_function, typed_allowed
from warded.sql.render import check_rendered, render


def _denied(sql: str, dialect: str = "duckdb") -> WardedError:
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect=dialect, max_rows=1000)
    assert exc.value.code is ErrorCode.FUNCTION_DENIED, exc.value.message
    return exc.value


@pytest.mark.parametrize(
    ("dialect", "sql", "function"),
    [
        # SQLGlot renders approx_quantiles(x, n) as a list of n + 1 literals: the guard's
        # own regeneration ran out of memory before any timeout
        ("duckdb", "SELECT approx_quantiles(id, 100000000) AS q FROM t", "approx_quantiles"),
        # rendered for DuckDB as a RANGE row generator
        ("duckdb", "SELECT zipf(1, 100000000000, 1) AS z", "zipf"),
        ("duckdb", "SELECT unnest([1, 2]) AS u", "explode"),
        ("duckdb", "SELECT generate_series(1, 3) AS g", "generate_series"),
        ("duckdb", "SELECT range(5) AS r", "generate_series"),
        ("duckdb", "SELECT approx_top_k(id, 10) AS t FROM t", "approx_top_k"),
        ("duckdb", "SELECT randstr(10, 1) AS r", "randstr"),
        ("duckdb", "SELECT bar(1, 0, 10, 1000000) AS b", "bar"),  # untyped, not listed
        ("sqlite", "SELECT zeroblob(1000000000) AS b", "zeroblob"),
        ("sqlite", "SELECT list_transform([1], x -> x) AS l", "list_transform"),  # DuckDB only
        ("postgres", "SELECT printf('%5s', 'a') AS s", "printf"),  # formats: two dialects
        ("mysql", "SELECT format(1.5, 100000) AS s", "number_to_str"),  # 100,000 decimals
    ],
)
def test_functions_off_the_allow_list_are_denied(dialect: str, sql: str, function: str) -> None:
    assert _denied(sql, dialect).details["function"] == function


@pytest.mark.parametrize(
    ("dialect", "sql"),
    [
        ("duckdb", "SELECT approx_quantile(id, 0.5), quantile_cont(id, [0.25, 0.75]) FROM t"),
        ("duckdb", "SELECT date_trunc('month', d), strftime(d, '%Y'), epoch(d) FROM t"),
        ("duckdb", "SELECT list_transform(l, x -> x + 1), struct_pack(a := 1), [1, 2] FROM t"),
        ("duckdb", "SELECT string_agg(name, ','), list(name), arg_max(a, b), mode(a) FROM t"),
        ("duckdb", "SELECT initcap(s), reverse(s), md5(s), sha256(s), uuid() FROM t"),
        ("duckdb", "SELECT a::INT, TRY_CAST(a AS DOUBLE), coalesce(a, b), nullif(a, b) FROM t"),
        ("sqlite", "SELECT group_concat(a, ','), strftime('%Y', d), date(d), hex(a) FROM t"),
        ("sqlite", "SELECT iif(a, 1, 2), instr(a, 'b'), substr(a, 1, 2), typeof(a) FROM t"),
        ("postgres", "SELECT date_trunc('month', d), string_agg(a, ','), now() FROM t"),
    ],
)
def test_reviewed_functions_pass(dialect: str, sql: str) -> None:
    guard_sql(sql, dialect=dialect, max_rows=1000)


def test_a_class_is_never_implied_by_its_parent() -> None:
    # LowerHex is a Hex subclass: allowing Hex must not allow it implicitly
    node = exp.LowerHex(this=exp.column("a"))
    assert exp.Hex in typed_allowed("duckdb")
    assert check_function(node, dialect="duckdb", in_from=False) is not None


def test_every_dialect_has_a_typed_allow_list() -> None:
    assert set(TYPED_ALLOWED) == {
        "sqlite", "duckdb", "postgres", "mysql", "snowflake", "bigquery", "databricks"
    }  # fmt: skip
    assert typed_allowed("unknown") == frozenset()


@pytest.mark.parametrize(
    ("dialect", "sql", "function"),
    [
        ("duckdb", "SELECT * FROM range(5)", "generate_series"),
        ("duckdb", "SELECT r FROM (SELECT 1) AS t, UNNEST([1, 2]) AS u(r)", "unnest"),
        ("duckdb", "SELECT unnest([1, 2]) AS u", "explode"),
        ("sqlite", "SELECT value FROM json_each('[1, 2]')", "json_each"),
    ],
)
def test_rendered_sql_is_checked_for_row_generators(dialect: str, sql: str, function: str) -> None:
    with pytest.raises(WardedError) as exc:
        check_rendered(sql, dialect=dialect)
    assert exc.value.code is ErrorCode.FUNCTION_DENIED
    assert exc.value.details["function"] == function


def test_rendering_refuses_an_expansion_into_a_row_generator() -> None:
    # An AST that skipped the guard (as a model expression could): rendering zipf for
    # DuckDB produces a RANGE subquery, which the rendered-SQL check refuses.
    tree = exp.select(
        exp.Zipf(
            this=exp.Literal.number(1),
            elementcount=exp.Literal.number(10),
            gen=exp.Literal.number(1),
        ).as_("z")
    )
    with pytest.raises(WardedError) as exc:
        render(tree, dialect="duckdb")
    assert exc.value.code is ErrorCode.FUNCTION_DENIED


def test_ordinary_rendered_sql_passes() -> None:
    check_rendered(
        'SELECT "a"."x", count(*) FROM (SELECT x FROM main.t AS __warded_t) AS "a" GROUP BY 1',
        dialect="duckdb",
    )
    check_rendered(
        "SELECT x FROM main.t NOT INDEXED WHERE warded_sha256(x) = 'a'", dialect="sqlite"
    )
