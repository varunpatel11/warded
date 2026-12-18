"""CTE scoping and renaming in the binder (security review F1).

Inside ``WITH RECURSIVE``, DuckDB reads a CTE's own name as the base table except in the
recursive term. A binder that treated such a name as the CTE left a physical table name
in the bound query, which the backend then read ungoverned. These tests pin the rule
and the structural guarantee behind it: after binding, every table is a scan reference
or a CTE with a reserved name, and every CTE source is in scope.
"""

from __future__ import annotations

import pytest
from sqlglot import exp

from support.demo_catalog import FakeCatalog
from warded.errors import ErrorCode, WardedError
from warded.ir import BoundQuery, iter_scan_refs
from warded.sql import bind_sql, guard_sql
from warded.sql.scoping import is_reserved_cte, unbound_tables
from warded.types import Address, NamespacePath

CAMPAIGNS = Address("marketing", "default", "main", "campaigns")
ATTRIBUTION = Address("marketing", "default", "main", "attributed_orders")


def everything(_: NamespacePath) -> bool:
    return True


def _bind(sql: str, source: str | None = "marketing", dialect: str = "duckdb") -> BoundQuery:
    return bind_sql(
        guard_sql(sql, dialect=dialect, max_rows=1000),
        dialect=dialect,
        catalog=FakeCatalog(),
        pinned_source=source,
        visible=everything,
        source_gate=lambda s: s in {"shop", "marketing"},
        input_sql=sql,
    )


def _assert_fully_bound(bound: BoundQuery) -> None:
    scans = {id(t) for _, t in iter_scan_refs(bound.ast)}
    for table in bound.ast.find_all(exp.Table):
        assert id(table) in scans or is_reserved_cte(table.name), table.sql()
    assert unbound_tables(bound.ast, is_scan=lambda t: id(t) in scans) == []


@pytest.mark.parametrize(
    ("sql", "scanned"),
    [
        # rf-021: a self-reference in a body that is not a UNION is the base table
        ("WITH RECURSIVE campaigns AS (SELECT * FROM campaigns) SELECT * FROM campaigns",
         [CAMPAIGNS]),
        # rf-022: the anchor of a recursive UNION reads the base table too
        ("WITH RECURSIVE campaigns AS (SELECT * FROM campaigns UNION ALL"
         " SELECT * FROM campaigns WHERE false) SELECT count(*) AS n FROM campaigns",
         [CAMPAIGNS]),
        # rf-023: RECURSIVE applies to the whole list; the second CTE is not recursive
        ("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3),"
         " attributed_orders AS (SELECT * FROM attributed_orders) SELECT * FROM attributed_orders",
         [ATTRIBUTION]),
        # no RECURSIVE keyword: a CTE never sees itself
        ("WITH campaigns AS (SELECT * FROM campaigns) SELECT * FROM campaigns", [CAMPAIGNS]),
        # a genuine recursive CTE reads no table at all
        ("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3)"
         " SELECT n FROM r", []),
    ],
)  # fmt: skip
def test_self_references_bind_like_the_backend_reads_them(sql: str, scanned: list[Address]) -> None:
    bound = _bind(sql)
    assert [s.address for s in bound.scans.values()] == scanned
    _assert_fully_bound(bound)


@pytest.mark.parametrize(
    "sql",
    [
        "WITH RECURSIVE duckdb_tables AS (SELECT * FROM duckdb_tables) SELECT * FROM duckdb_tables",
        'WITH RECURSIVE "/etc/passwd" AS (SELECT * FROM "/etc/passwd") SELECT * FROM "/etc/passwd"',
        "WITH RECURSIVE x AS (SELECT * FROM x UNION ALL SELECT * FROM x) SELECT * FROM x",
    ],
)
def test_a_self_reference_to_a_name_that_is_no_relation_is_unknown(sql: str) -> None:
    with pytest.raises(WardedError) as exc:
        _bind(sql)
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION


def test_ctes_get_reserved_names_and_keep_the_written_alias() -> None:
    bound = _bind(
        "WITH emea AS (SELECT id, region FROM campaigns WHERE region = 'EMEA'),"
        " ids AS (SELECT emea.id FROM emea) SELECT ids.id, e.region FROM ids JOIN emea e"
        " ON e.id = ids.id"
    )
    _assert_fully_bound(bound)
    names = [cte.alias_or_name for cte in bound.ast.find_all(exp.CTE)]
    assert all(is_reserved_cte(n) for n in names) and len(set(names)) == 2
    sql = bound.ast.sql(dialect="duckdb")
    assert " emea" not in sql.split("AS (")[0]  # the definition is renamed
    assert "AS emea" in sql and "AS e" in sql  # references keep their names as aliases


def test_nested_with_scopes_do_not_leak_outwards() -> None:
    # The CTE defined inside the derived table does not shadow the outer 'campaigns'.
    bound = _bind(
        "SELECT * FROM (WITH campaigns AS (SELECT 1 AS id) SELECT id FROM campaigns) AS t,"
        " campaigns"
    )
    assert [s.address for s in bound.scans.values()] == [CAMPAIGNS]
    _assert_fully_bound(bound)


def test_recursive_ctes_still_run_on_both_embedded_engines() -> None:
    import sqlite3

    import duckdb

    from warded.sql import render

    sql = "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT n FROM r"
    for dialect in ("sqlite", "duckdb"):
        bound = _bind(sql, source="shop" if dialect == "sqlite" else "marketing", dialect=dialect)
        text = render(bound.ast, dialect=dialect)
        assert "__wardedcte_1" in text
        if dialect == "sqlite":
            rows = sqlite3.connect(":memory:").execute(text).fetchall()
        else:
            rows = duckdb.connect().execute(text).fetchall()
        assert [r[0] for r in rows] == [1, 2, 3]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM __wardedcte_1",
        "WITH __wardedcte_1 AS (SELECT 1 AS a) SELECT a FROM __wardedcte_1",
        'SELECT 1 AS "__WardedCte_2"',
        "SELECT * FROM __warded_s1",
    ],
)
def test_callers_cannot_write_reserved_names(sql: str) -> None:
    """The names the binder introduces can never collide with a written one."""
    with pytest.raises(WardedError) as exc:
        guard_sql(sql, dialect="duckdb", max_rows=10)
    assert exc.value.code is ErrorCode.PARSE_ERROR
