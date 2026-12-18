"""WP-5 acceptance: planning single-source and cross-source queries.

Builds ``GovernedQuery`` objects by hand (via ``seal_governed``, which tests may call) so
the planner can be tested before WP-4 lands.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest
import sqlglot
from sqlglot import exp

from support.demo_catalog import FakeCatalog
from warded.config.models import FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.errors import ErrorCode, WardedError
from warded.ir import (
    BoundQuery,
    GovernedQuery,
    GovernedScan,
    PageSpec,
    ScanPolicy,
    ScanRef,
    make_scan_ref,
    scan_table_name,
    seal_governed,
)
from warded.plan import PlannerImpl
from warded.types import Address, QueryMode

pytestmark = pytest.mark.pending("WP-5")

Ctx = Callable[..., CallContext]
ORDERS = Address("shop", "default", "main", "orders")
ATTR = Address("marketing", "default", "main", "attributed_orders")


def _scan(sid: str, addr: Address, sql: str) -> GovernedScan:
    select = sqlglot.parse_one(sql)
    assert isinstance(select, exp.Select)
    policy = ScanPolicy(addr, "admin", "sql", (), (), 0, {}, None)
    return GovernedScan(sid, addr, addr.source, select, policy)


def _governed(sql: str, scans: dict[str, tuple[Address, str, str]]) -> GovernedQuery:
    ast = sqlglot.parse_one(sql, read="duckdb")
    for table in list(ast.find_all(exp.Table)):
        for sid, (_, alias, _) in scans.items():
            if table.name == sid:
                table.replace(make_scan_ref(sid, alias))
    assert isinstance(ast, exp.Select)
    gscans = {sid: _scan(sid, addr, gsql) for sid, (addr, _, gsql) in scans.items()}
    refs = {sid: ScanRef(sid, addr, alias) for sid, (addr, alias, _) in scans.items()}
    bound = BoundQuery(QueryMode.SQL, ast, "duckdb", refs, ())
    return GovernedQuery(bound, ast, gscans, (), seal_governed(ast, gscans))


def _planner(federation: bool = True) -> PlannerImpl:
    return PlannerImpl(
        FakeCatalog(),
        limits=LimitsConfig(max_rows=1000, max_page_size=1000),
        federation=FederationConfig(enabled=federation),
        source_dialects={"shop": "sqlite", "marketing": "duckdb"},
        source_federation={"shop": True, "marketing": True},
    )


PAGE = PageSpec(offset=0, page_size=100, max_rows=1000)


def test_single_source_is_pushed_down_whole(make_ctx: Ctx) -> None:
    g = _governed(
        "SELECT o.status, count(*) AS n FROM s1 GROUP BY o.status ORDER BY n DESC",
        {"s1": (ORDERS, "o", "SELECT id, status FROM main.orders")},
    )
    plan = _planner().plan(g, PAGE, make_ctx("ada"))
    (frag,) = plan.fragments
    assert frag.final and frag.source == "shop" and plan.remainder_sql is None
    assert scan_table_name("s1") not in frag.sql and "LIMIT 101" in frag.sql


def test_cross_source_splits_into_fragments_and_remainder(make_ctx: Ctx) -> None:
    g = _governed(
        "SELECT count(*) AS n FROM s1 JOIN s2 ON o.id = a.order_id WHERE o.status = 'completed'",
        {
            "s1": (ORDERS, "o", "SELECT id, status FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id, campaign_id FROM main.attributed_orders"),
        },
    )
    plan = _planner().plan(g, PAGE, make_ctx("ada"))
    assert plan.federated and plan.remainder_sql
    assert {f.source for f in plan.fragments} == {"shop", "marketing"}
    shop = next(f for f in plan.fragments if f.source == "shop")
    assert "'completed'" in shop.sql  # single-scan conjunct pushed down
    assert all(f.row_cap == LimitsConfig().fragment_max_rows for f in plan.fragments)


def test_federation_disabled(make_ctx: Ctx) -> None:
    g = _governed(
        "SELECT 1 AS x FROM s1 JOIN s2 ON o.id = a.order_id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    with pytest.raises(WardedError) as exc:
        _planner(federation=False).plan(g, PAGE, make_ctx("ada"))
    assert exc.value.code is ErrorCode.CROSS_SOURCE_DENIED


def test_tampered_governed_query_is_refused(make_ctx: Ctx) -> None:
    g = _governed(
        "SELECT o.id FROM s1", {"s1": (ORDERS, "o", "SELECT id FROM main.orders WHERE 1 = 0")}
    )
    where = g.scans["s1"].select.args["where"]
    where.replace(exp.Where(this=exp.true()))
    with pytest.raises(WardedError) as exc:
        _planner().plan(g, PAGE, make_ctx("ada"))
    assert exc.value.code is ErrorCode.INTERNAL_ERROR
