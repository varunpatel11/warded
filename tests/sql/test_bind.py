"""WP-2 acceptance: binding references to relations, scoping, and the cross-source gate."""

from __future__ import annotations

import pytest

from support.demo_catalog import FakeCatalog
from warded.errors import ErrorCode, WardedError
from warded.ir import BoundQuery, iter_scan_refs
from warded.sql import bind_sql, guard_sql
from warded.types import Address, NamespacePath

pytestmark = pytest.mark.pending("WP-2")


def everything(_: NamespacePath) -> bool:
    return True


def _bind(
    sql: str, *, source: str | None, dialect: str, gate: set[str] | None = None
) -> BoundQuery:
    allowed = {"shop", "marketing"} if gate is None else gate
    ast = guard_sql(sql, dialect=dialect, max_rows=1000)
    return bind_sql(
        ast,
        dialect=dialect,
        catalog=FakeCatalog(),
        pinned_source=source,
        visible=everything,
        source_gate=lambda s: s in allowed,
        input_sql=sql,
    )


def test_bound_ast_contains_no_backend_names() -> None:
    bound = _bind(
        "SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id",
        source="shop",
        dialect="sqlite",
    )
    assert {s.address.relation for s in bound.scans.values()} == {"orders", "customers"}
    assert len(list(iter_scan_refs(bound.ast))) == 2
    sql = bound.ast.sql()
    assert "orders" not in sql.replace('"o"', "") and "customers" not in sql


def test_cte_shadowing_binds_inner_table_only() -> None:
    bound = _bind(
        "WITH campaigns AS (SELECT * FROM main.campaigns) SELECT * FROM campaigns",
        source="marketing",
        dialect="duckdb",
    )
    assert [s.address for s in bound.scans.values()] == [
        Address("marketing", "default", "main", "campaigns")
    ]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM marketing.main.campaigns",
        'SELECT * FROM "main"."Campaigns"',
        "SELECT * FROM CAMPAIGNS",
    ],
)
def test_native_name_forms(sql: str) -> None:
    bound = _bind(sql, source="marketing", dialect="duckdb")
    assert [s.address.relation for s in bound.scans.values()] == ["campaigns"]


def test_cross_source_short_forms() -> None:
    bound = _bind(
        "SELECT a.campaign_id FROM marketing.attributed_orders a JOIN shop.orders o ON o.id = a.order_id",
        source=None,
        dialect="duckdb",
    )
    assert bound.sources == {"shop", "marketing"}


@pytest.mark.parametrize(
    ("sql", "source", "gate", "code"),
    [
        ("SELECT * FROM shop.main.customers", "marketing", None, ErrorCode.CROSS_SOURCE_DENIED),
        ("SELECT * FROM marketing.campaigns", None, {"shop"}, ErrorCode.CROSS_SOURCE_DENIED),
        ("SELECT * FROM sqlite_master", "shop", None, ErrorCode.UNKNOWN_RELATION),
        ("SELECT * FROM '/etc/passwd'", "marketing", None, ErrorCode.UNKNOWN_RELATION),
        ("SELECT * FROM customer_backup", "shop", None, ErrorCode.UNKNOWN_RELATION),
    ],
)
def test_refusals(sql: str, source: str | None, gate: set[str] | None, code: ErrorCode) -> None:
    dialect = "sqlite" if source == "shop" else "duckdb"
    with pytest.raises(WardedError) as exc:
        _bind(sql, source=source, dialect=dialect, gate=gate)
    assert exc.value.code is code
