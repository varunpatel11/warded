"""Scan references, inlining and the governance seal."""

from __future__ import annotations

import pytest
import sqlglot
from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.ir import (
    BoundQuery,
    GovernedQuery,
    GovernedScan,
    ScanPolicy,
    ScanRef,
    inline_scans,
    iter_scan_refs,
    make_scan_ref,
    scan_table_name,
    seal_governed,
    verify_seal,
)
from warded.types import Address, QueryMode

ORDERS = Address("shop", "default", "main", "orders")


def _bound() -> BoundQuery:
    ast = sqlglot.parse_one("SELECT o.status, COUNT(*) AS n FROM x AS o GROUP BY o.status")
    table = ast.find(exp.Table)
    assert table is not None
    table.replace(make_scan_ref("s1", "o"))
    assert isinstance(ast, exp.Select)
    return BoundQuery(
        mode=QueryMode.SQL,
        ast=ast,
        dialect="sqlite",
        scans={"s1": ScanRef("s1", ORDERS, "o", "orders")},
        requested=(),
    )


def _governed(bound: BoundQuery) -> GovernedQuery:
    select = sqlglot.parse_one("SELECT id, status FROM main.orders WHERE status <> 'pending'")
    assert isinstance(select, exp.Select)
    policy = ScanPolicy(
        address=ORDERS,
        role="analyst",
        path="sql",
        visible_columns=(),
        denied_columns=(),
        hidden_column_count=0,
        masks={},
        row_predicate=None,
    )
    scans = {"s1": GovernedScan("s1", ORDERS, "shop", select, policy)}
    return GovernedQuery(bound, bound.ast, scans, (), seal_governed(bound.ast, scans))


def test_scan_refs_hide_backend_names() -> None:
    bound = _bound()
    refs = list(iter_scan_refs(bound.ast))
    assert [sid for sid, _ in refs] == ["s1"]
    sql = bound.ast.sql()
    assert scan_table_name("s1") in sql
    assert "orders" not in sql.replace(scan_table_name("s1"), "")


def test_inline_replaces_every_scan_with_its_governed_select() -> None:
    governed = _governed(_bound())
    sql = inline_scans(governed.ast, governed.scans).sql(dialect="sqlite")
    assert scan_table_name("s1") not in sql
    assert "status <> 'pending'" in sql
    assert '"o"' in sql  # alias preserved for outer references


def test_inline_without_governed_scan_fails_closed() -> None:
    with pytest.raises(WardedError) as exc:
        inline_scans(_bound().ast, {})
    assert exc.value.code is ErrorCode.INTERNAL_ERROR


def test_seal_detects_mutation_after_govern() -> None:
    governed = _governed(_bound())
    verify_seal(governed)
    where = governed.scans["s1"].select.args["where"]
    where.replace(exp.Where(this=exp.true()))
    with pytest.raises(WardedError) as exc:
        verify_seal(governed)
    assert exc.value.code is ErrorCode.INTERNAL_ERROR
