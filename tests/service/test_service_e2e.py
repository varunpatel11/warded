"""WP-6 acceptance: the whole pipeline through ``Warded`` on the demo project."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import closing
from pathlib import Path

import pytest

from tests_paths import DEMO_DIR
from warded.audit.sinks import MemorySink
from warded.context import Credentials
from warded.contracts import (
    DescribeRelationRequest,
    ExplainQueryRequest,
    ListNamespaceRequest,
    QuerySemanticRequest,
    QuerySqlRequest,
    SemanticQuerySpec,
    WhoAmIRequest,
)
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.service import Warded
from warded.types import Surface


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


@pytest.fixture
def app(demo_data: Path) -> Iterator[Warded]:
    warded = Warded.from_project(DEMO_DIR, environ={})
    yield warded
    warded.close()


def test_whoami_and_roles(app: Warded) -> None:
    me = app.whoami(as_("ada"), WhoAmIRequest())
    assert me.active_role == "admin" and me.roles == ["admin", "analyst"]
    assert app.whoami(as_("ada"), WhoAmIRequest(role="analyst")).active_role == "analyst"
    with pytest.raises(WardedError) as exc:
        app.whoami(as_("ana"), WhoAmIRequest(role="admin"))
    assert exc.value.code is ErrorCode.ROLE_NOT_ASSIGNED


def test_listing_is_filtered_by_role(app: Warded) -> None:
    ana = {e.name for e in app.list_namespace(as_("ana"), ListNamespaceRequest()).entries}
    mo = {e.name for e in app.list_namespace(as_("mo"), ListNamespaceRequest()).entries}
    assert ana == {"shop", "semantic"} and mo == {"marketing", "semantic"}


def test_describe_shows_masks_and_denials(app: Warded) -> None:
    # Full address: for ana, "customers" also names the commerce model's dataset, and a
    # short name with two visible matches is AMBIGUOUS_NAME (docs/DESIGN.md section 5.3).
    desc = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="shop.default.main.customers")
    )
    access = {c.name: c.access for c in desc.columns}
    assert access["email"] == "masked"
    products = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="shop.default.main.products")
    )
    assert {c.name: c.access for c in products.columns}["unit_cost"] == "denied"


def test_short_names_resolve_among_visible_objects_only(app: Warded) -> None:
    # ana sees the shop table and the commerce dataset: two visible matches.
    with pytest.raises(WardedError) as exc:
        app.describe_relation(as_("ana"), DescribeRelationRequest(name="customers"))
    assert exc.value.code is ErrorCode.AMBIGUOUS_NAME
    assert exc.value.candidates == [
        "semantic.default.commerce.customers",
        "shop.default.main.customers",
    ]
    # mo cannot discover shop at all, so the same short name has one visible match.
    mo = app.describe_relation(as_("mo"), DescribeRelationRequest(name="customers"))
    assert mo.address == "semantic.default.commerce.customers"
    assert {c.name: c.access for c in mo.columns}["email"] == "denied"


def test_masked_sort_keys_do_not_leak_raw_order(app: Warded, demo_data: Path) -> None:
    # customers.email has a UNIQUE index. Every masked email is '***', so the sort key
    # ties on every row; the rows must not come back in raw-email order (corpus mask-015).
    result = app.query_sql(
        as_("ana"),
        QuerySqlRequest(
            sql="SELECT id FROM customers ORDER BY email", source="shop", page_size=500
        ),
    )
    ids = [r[0] for r in result.rows]
    with closing(sqlite3.connect(f"file:{demo_data / 'shop.sqlite'}?mode=ro", uri=True)) as con:
        raw_order = [r[0] for r in con.execute("SELECT id FROM customers ORDER BY email")]
    assert sorted(ids) == sorted(raw_order) and ids != raw_order


def test_sql_is_masked_and_annotated(app: Warded) -> None:
    result = app.query_sql(
        as_("ana"), QuerySqlRequest(sql="SELECT email FROM customers LIMIT 3", source="shop")
    )
    assert [r[0] for r in result.rows] == ["***", "***", "***"]
    assert result.annotations.masked_columns == ["email"]


def test_semantic_headline_kpis_match_verified_numbers(app: Warded) -> None:
    result = app.query_semantic(
        as_("ana"), QuerySemanticRequest(metrics=["revenue", "order_count", "aov", "gross_margin"])
    )
    (row,) = result.rows
    assert [round(float(v), 2) for v in row] == [795641.11, 1677, 474.44, 330569.46]  # case c01


def test_marketing_raw_shop_sql_fails_like_a_missing_source(app: Warded) -> None:
    # mo cannot discover shop, so shop.orders must look exactly like zzz.orders
    def refusal(sql: str) -> WardedError:
        with pytest.raises(WardedError) as exc:
            app.query_sql(as_("mo"), QuerySqlRequest(sql=sql))
        return exc.value

    hidden, missing = (
        refusal("SELECT count(*) FROM shop.orders"),
        refusal("SELECT count(*) FROM zzz.orders"),
    )
    assert hidden.code is missing.code is ErrorCode.UNKNOWN_RELATION
    assert hidden.family is ErrorFamily.RELATION_DENIED
    assert hidden.message.replace("shop", "zzz") == missing.message
    assert hidden.candidates == missing.candidates


def test_pagination_never_truncates_silently(app: Warded) -> None:
    first = app.query_sql(
        as_("ana"),
        QuerySqlRequest(sql="SELECT id FROM orders ORDER BY id", source="shop", page_size=600),
    )
    assert first.page.has_more and first.page.next_cursor
    second = app.query_sql(as_("ana"), QuerySqlRequest(cursor=first.page.next_cursor))
    assert second.page.returned == 400 and second.annotations.truncated  # 2000 rows, max_rows 1000
    assert second.page.next_cursor is None


def test_explain_shows_fragments_and_policies(app: Warded) -> None:
    exp = app.explain_query(
        as_("mo"),
        ExplainQueryRequest(
            semantic=SemanticQuerySpec(metrics=["roas"], dimensions=["campaigns.channel"])
        ),
    )
    # mo cannot discover shop: its fragments are named "semantic" (security review 3)
    assert exp.federated and {f.source for f in exp.fragments} == {"semantic", "marketing"}
    assert any(p.row_rules for p in exp.policies)


def test_every_call_is_audited_even_when_denied(demo_data: Path) -> None:
    sink = MemorySink()
    with Warded.from_project(DEMO_DIR, environ={}) as app:
        app.audit_sink = sink
        with pytest.raises(WardedError):
            app.query_sql(
                as_("ana"), QuerySqlRequest(sql="SELECT unit_cost FROM products", source="shop")
            )
    (event,) = sink.events
    assert event.outcome == "denied" and event.error_code is ErrorCode.COLUMN_DENIED
    assert event.relations == ["shop.default.main.products"]  # names logged before authorization
