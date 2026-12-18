"""WP-6 acceptance: the whole pipeline through ``Warded`` on the demo project."""

from __future__ import annotations

from collections.abc import Iterator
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

pytestmark = pytest.mark.pending("WP-6")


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


def test_marketing_raw_shop_sql_is_cross_source_denied(app: Warded) -> None:
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_("mo"), QuerySqlRequest(sql="SELECT count(*) FROM shop.orders"))
    assert exc.value.family is ErrorFamily.CROSS_SOURCE_DENIED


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
    assert exp.federated and {f.source for f in exp.fragments} == {"shop", "marketing"}
    assert any(p.row_rules for p in exp.policies)


def test_every_call_is_audited_even_when_denied(demo_data: Path) -> None:
    sink = MemorySink()
    app = Warded.from_project(DEMO_DIR, environ={})
    app._audit = sink  # type: ignore[attr-defined]  # WP-6 may expose a supported hook instead
    with pytest.raises(WardedError):
        app.query_sql(
            as_("ana"), QuerySqlRequest(sql="SELECT unit_cost FROM products", source="shop")
        )
    (event,) = sink.events
    assert event.outcome == "denied" and event.error_code is ErrorCode.COLUMN_DENIED
    assert event.relations == ["shop.default.main.products"]  # names logged before authorization
