"""WP-2: qualification against a governed schema, scan column usage and lineage."""

from __future__ import annotations

import pytest
import sqlglot
from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.sql import column_lineage, qualify_columns
from warded.sql.qualify import GovernedSchema, columns_by_scan
from warded.types import DataType

S, INT, F = DataType.STRING, DataType.INTEGER, DataType.FLOAT

# products as the analyst sees it: unit_cost denied; customers fully visible
SCHEMA: GovernedSchema = {
    "__warded_s1": [("id", INT), ("sku", S), ("name", S), ("category", S)],
    "__warded_s2": [("order_id", INT), ("product_id", INT), ("quantity", INT), ("unit_price", F)],
    "__warded_s3": [("id", INT), ("name", S), ("email", S)],
}
DENIED = {"__warded_s1": frozenset({"unit_cost"})}


def _q(sql: str, dialect: str = "sqlite") -> exp.Expr:
    return qualify_columns(
        sqlglot.parse_one(sql, read=dialect), schema=SCHEMA, denied=DENIED, dialect=dialect
    )


def _code(sql: str, dialect: str = "sqlite") -> ErrorCode:
    with pytest.raises(WardedError) as exc:
        _q(sql, dialect)
    return exc.value.code


def test_star_expands_to_visible_columns_only() -> None:
    q = _q('SELECT * FROM __warded_s1 AS "p"')
    assert q.named_selects == ["id", "sku", "name", "category"]


def test_ambiguous_unqualified_column_names_its_candidates() -> None:
    with pytest.raises(WardedError) as exc:
        _q('SELECT name FROM __warded_s1 AS "p" JOIN __warded_s3 AS "c" ON p.id = c.id')
    assert exc.value.code is ErrorCode.AMBIGUOUS_COLUMN
    assert exc.value.family.value == "COLUMN_DENIED"
    assert exc.value.candidates == ["c.name", "p.name"]
    # one exposing source is not an ambiguity
    assert _q('SELECT email FROM __warded_s1 AS "p" JOIN __warded_s3 AS "c" ON p.id = c.id')
    # a denied name is refused as denied, never offered as a candidate
    assert _code("SELECT unit_cost FROM __warded_s1 AS p, __warded_s3 AS c") is (
        ErrorCode.COLUMN_DENIED
    )


def test_star_exclude_and_table_star() -> None:
    q = _q('SELECT p.* EXCLUDE (sku) FROM __warded_s1 AS "p"', "duckdb")
    assert q.named_selects == ["id", "name", "category"]


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT unit_cost FROM __warded_s1 AS "products"',
        'SELECT "products".unit_cost FROM __warded_s1 AS "products"',
        'SELECT "UNIT_COST" FROM __warded_s1 AS "PRODUCTS"',
        'SELECT id FROM __warded_s1 AS "p" ORDER BY unit_cost',
        'SELECT category FROM __warded_s1 AS "p" GROUP BY category HAVING max(unit_cost) > 50',
        'SELECT t.x FROM (SELECT unit_cost AS x FROM __warded_s1 AS "p") AS t',
        'WITH c AS (SELECT * FROM __warded_s1 AS "p") SELECT unit_cost FROM c',
        'WITH c AS (SELECT * FROM __warded_s1 AS "p") SELECT c.unit_cost FROM c',
        'SELECT name FROM __warded_s1 AS "p" NATURAL JOIN (SELECT 1.0 AS unit_cost) AS t',
        'SELECT p.name FROM __warded_s1 AS "p" JOIN (SELECT 1.0 AS unit_cost) AS t USING (unit_cost)',
        'SELECT id FROM __warded_s1 AS "p" WHERE EXISTS (SELECT 1 FROM __warded_s1 AS "q" WHERE q.id = p.id AND q.unit_cost < 1)',
        'SELECT p.id FROM __warded_s1 AS "p" JOIN __warded_s2 AS "oi" ON oi.product_id = p.id WHERE unit_cost > 1',
    ],
)
def test_denied_column_references_are_column_denied(sql: str) -> None:
    assert _code(sql) is ErrorCode.COLUMN_DENIED


def test_unknown_column_has_candidates_and_position() -> None:
    sql = 'SELECT nmae FROM __warded_s1 AS "p"'
    with pytest.raises(WardedError) as exc:
        _q(sql)
    assert exc.value.code is ErrorCode.UNKNOWN_COLUMN
    assert "name" in exc.value.candidates
    assert exc.value.position is not None
    assert exc.value.position.start == sql.index("nmae")
    assert exc.value.position.col == sql.index("nmae") + 1


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT category FROM __warded_s1 AS "p" GROUP BY category HAVING max(nosuch) > 1',
        'WITH c AS (SELECT id FROM __warded_s1 AS "p") SELECT c.name FROM c',
        'SELECT x.id FROM __warded_s1 AS "p"',
    ],
)
def test_unknown_columns_anywhere(sql: str) -> None:
    assert _code(sql) is ErrorCode.UNKNOWN_COLUMN


@pytest.mark.parametrize(
    "sql",
    [
        'SELECT category, max(id) AS m FROM __warded_s1 AS "p" GROUP BY category HAVING max(id) > 5',
        'SELECT email AS contact FROM __warded_s3 AS "c" ORDER BY contact',
        'SELECT name AS unit_cost FROM __warded_s1 AS "p" ORDER BY unit_cost',
        'SELECT name FROM __warded_s3 AS "c" UNION SELECT email FROM __warded_s3 AS "d" ORDER BY name',
        'SELECT c.id, (SELECT max(o.quantity) FROM __warded_s2 AS "o" WHERE o.order_id = c.id) AS m FROM __warded_s3 AS "c"',
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT n FROM r",
        "SELECT t.k FROM (SELECT 1 AS k) AS t",
        'SELECT name FROM __warded_s1 AS "p" NATURAL JOIN (SELECT 1 AS id) AS t',
        'SELECT p.name FROM __warded_s1 AS "p" JOIN (SELECT 1 AS id) AS t USING (id)',
    ],
)
def test_valid_queries_qualify(sql: str) -> None:
    _q(sql)


def test_input_is_not_mutated() -> None:
    ast = sqlglot.parse_one('SELECT * FROM __warded_s1 AS "p"')
    before = ast.sql()
    qualify_columns(ast, schema=SCHEMA, denied=DENIED, dialect="sqlite")
    assert ast.sql() == before


def test_columns_by_scan_covers_every_clause() -> None:
    q = _q(
        'SELECT p.category, count(*) AS n FROM __warded_s1 AS "p" '
        'JOIN __warded_s2 AS "oi" ON oi.product_id = p.id '
        "WHERE oi.quantity > 1 GROUP BY p.category HAVING max(oi.unit_price) > 2"
    )
    assert columns_by_scan(q) == {
        "s1": frozenset({"category", "id"}),
        "s2": frozenset({"product_id", "quantity", "unit_price"}),
    }


def test_lineage_through_cte_with_transforms_and_types() -> None:
    q = _q(
        'WITH x AS (SELECT id, email AS e FROM __warded_s3 AS "c") '
        "SELECT e, upper(e) AS u, count(*) AS n, row_number() OVER (ORDER BY e) AS rn, id "
        "FROM x GROUP BY e, id"
    )
    out = {c.output: c for c in column_lineage(q, schema=SCHEMA, dialect="sqlite")}
    assert list(out) == ["e", "u", "n", "rn", "id"]
    assert out["e"].inputs == (("s3", "email"),) and out["e"].transform == "direct"
    assert out["u"].inputs == (("s3", "email"),) and out["u"].transform == "expression"
    assert out["n"].inputs == () and out["n"].transform == "aggregate"
    assert out["rn"].transform == "window"
    assert out["e"].data_type is DataType.STRING
    assert out["n"].data_type is DataType.INTEGER
    assert out["id"].data_type is DataType.INTEGER


def test_lineage_of_union_reaches_both_branches() -> None:
    q = _q('SELECT name FROM __warded_s3 AS "c" UNION SELECT email FROM __warded_s3 AS "d"')
    (only,) = column_lineage(q, schema=SCHEMA, dialect="sqlite")
    assert set(only.inputs) == {("s3", "name"), ("s3", "email")}
