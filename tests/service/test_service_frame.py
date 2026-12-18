"""WP-6: the ``Warded`` call frame on the real components and the demo databases.

Identity, roles, audit, cursors, admission, discovery and explain all run through the
real pipeline. Fault-injection doubles replace one component only where a test needs a
failure on demand (a crashing executor, a broken audit sink, a slow or re-entrant
query)."""

from __future__ import annotations

import dataclasses
import threading
from collections.abc import Callable

import pytest

from support.project import with_project
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.config.models import RoleLimits
from warded.context import CallContext, Credentials
from warded.contracts import (
    AuditGrantsRequest,
    DescribeRelationRequest,
    ExplainGrantsRequest,
    ExplainQueryRequest,
    ListNamespaceRequest,
    QuerySemanticRequest,
    QuerySqlRequest,
    SearchGlossaryRequest,
    SemanticQuerySpec,
    WhoAmIRequest,
)
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.ir import Plan, RawResult
from warded.service import Warded
from warded.types import AuthMethod, QueryMode, Surface

MakeApp = Callable[..., tuple[Warded, MemorySink]]


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


def raises(code: ErrorCode, fn: Callable[[], object]) -> WardedError:
    with pytest.raises(WardedError) as exc:
        fn()
    assert exc.value.code is code, exc.value
    return exc.value


# ---------------------------------------------------------------- identity and roles


def test_whoami_and_role_selection(make_app: MakeApp) -> None:
    app, sink = make_app()
    me = app.whoami(as_("ada"), WhoAmIRequest())
    assert (me.active_role, me.roles, me.auth_method) == ("admin", ["admin", "analyst"], "local")
    assert app.whoami(as_("ada"), WhoAmIRequest(role="analyst")).active_role == "analyst"
    mo = app.whoami(as_("mo"), WhoAmIRequest())
    assert mo.attributes == {"region": "EMEA"}
    err = raises(
        ErrorCode.ROLE_NOT_ASSIGNED, lambda: app.whoami(as_("ana"), WhoAmIRequest(role="admin"))
    )
    event = sink.events[-1]
    assert event.outcome == "denied" and event.error_code is ErrorCode.ROLE_NOT_ASSIGNED
    assert event.principal is not None and event.principal.subject == "ana"
    assert event.principal.role is None and event.principal.auth_method is AuthMethod.LOCAL
    assert err.query_id == event.query_id and err.to_detail().query_id == event.query_id


def test_unbound_subject_has_no_roles(make_app: MakeApp) -> None:
    app, _ = make_app()
    raises(ErrorCode.ROLE_NOT_ASSIGNED, lambda: app.whoami(as_("stranger"), WhoAmIRequest()))


def test_missing_credentials_are_unauthenticated_and_audited(make_app: MakeApp) -> None:
    app, sink = make_app()
    raises(
        ErrorCode.UNAUTHENTICATED,
        lambda: app.whoami(Credentials(surface=Surface.REST), WhoAmIRequest()),
    )
    (event,) = sink.events
    assert event.principal is None and event.outcome == "denied" and event.surface is Surface.REST


def test_local_identity_needs_allow_local(make_app: MakeApp, demo_config: LoadedConfig) -> None:
    config = with_project(demo_config, identity={"allow_local": False})
    app, _ = make_app(config=config)
    raises(ErrorCode.UNAUTHENTICATED, lambda: app.whoami(as_("ana"), WhoAmIRequest()))


# ---------------------------------------------------------------- SQL path


def test_sql_is_masked_annotated_and_audited(make_app: MakeApp) -> None:
    app, sink = make_app()
    result = app.query_sql(
        as_("ana"),
        QuerySqlRequest(
            sql="SELECT email FROM customers WHERE country = 'DE' LIMIT 3", source="shop"
        ),
    )
    assert result.rows and all(r == ["***"] for r in result.rows)
    assert result.annotations.masked_columns == ["email"]
    (event,) = sink.events
    assert event.outcome == "ok" and event.tool == "query_sql" and event.mode is QueryMode.SQL
    assert event.pinned_source == "shop"
    assert event.relations == ["shop.default.main.customers"]
    assert event.masked_columns == ["shop.default.main.customers.email"]
    assert event.sql is not None and "'DE'" not in event.sql and "?" in event.sql
    assert event.sql_fingerprint is not None and event.sql_fingerprint.startswith("sha256:")
    assert event.rows_returned == result.page.returned and event.fragments
    assert event.config_version == app.config.version


def test_denied_column_is_audited_with_names_before_authorization(make_app: MakeApp) -> None:
    app, sink = make_app()
    err = raises(
        ErrorCode.COLUMN_DENIED,
        lambda: app.query_sql(
            as_("ana"), QuerySqlRequest(sql="SELECT unit_cost FROM products", source="shop")
        ),
    )
    (event,) = sink.events
    assert event.outcome == "denied" and event.error_code is ErrorCode.COLUMN_DENIED
    assert event.relations == ["shop.default.main.products"]
    assert event.columns == ["shop.default.main.products.unit_cost"]
    assert event.stage is not None and err.to_detail().query_id == event.query_id


def test_star_drops_denied_columns_and_audits_no_star_columns(make_app: MakeApp) -> None:
    app, sink = make_app()
    result = app.query_sql(
        as_("ana"), QuerySqlRequest(sql="SELECT * FROM products LIMIT 2", source="shop")
    )
    assert [c.name for c in result.columns] == ["id", "sku", "name", "category"]
    assert sink.events[-1].columns == []  # a star names no column


def test_guard_refusals_are_audited(make_app: MakeApp) -> None:
    app, sink = make_app()
    raises(
        ErrorCode.WRITE_DENIED,
        lambda: app.query_sql(as_("ana"), QuerySqlRequest(sql="DELETE FROM orders", source="shop")),
    )
    event = sink.events[-1]
    assert event.outcome == "denied" and event.objects == ["orders"]
    # refused before parsing: the record comes from the tokens (security review F8)
    assert event.sql == "DELETE FROM orders"
    assert event.sql_fingerprint is not None and event.sql_fingerprint.startswith("sha256-tokens:")


def test_marketing_cannot_read_shop_with_sql(make_app: MakeApp) -> None:
    app, _ = make_app()
    err = raises(
        ErrorCode.UNKNOWN_RELATION,
        lambda: app.query_sql(as_("mo"), QuerySqlRequest(sql="SELECT count(*) FROM shop.orders")),
    )
    assert err.family is ErrorFamily.RELATION_DENIED
    assert "shop" not in "".join(err.candidates) and "source" not in err.details


def test_pinned_source_must_be_visible(make_app: MakeApp) -> None:
    app, _ = make_app()
    for source in ("marketing", "nowhere", "semantic"):
        err = raises(
            ErrorCode.UNKNOWN_SOURCE,
            lambda s=source: app.query_sql(  # type: ignore[misc]
                as_("ana"), QuerySqlRequest(sql="SELECT 1 FROM campaigns", source=s)
            ),
        )
        assert "marketing" not in err.candidates


def test_sql_length_is_limited(make_app: MakeApp, demo_config: LoadedConfig) -> None:
    app, _ = make_app(config=with_project(demo_config, limits={"max_sql_chars": 100}))
    sql = "SELECT id FROM orders WHERE " + " OR ".join(["id = 1"] * 20)
    raises(ErrorCode.INVALID_REQUEST, lambda: app.query_sql(as_("ana"), QuerySqlRequest(sql=sql)))


def test_pagination_follows_cursors(make_app: MakeApp) -> None:
    app, _ = make_app()
    sql = "SELECT id FROM orders WHERE id <= 25 ORDER BY id"
    first = app.query_sql(as_("ana"), QuerySqlRequest(sql=sql, source="shop", page_size=10))
    assert first.page.has_more and first.page.next_cursor
    second = app.query_sql(as_("ana"), QuerySqlRequest(cursor=first.page.next_cursor))
    assert second.page.offset == 10 and [r[0] for r in second.rows] == list(range(11, 21))
    third = app.query_sql(as_("ana"), QuerySqlRequest(cursor=second.page.next_cursor))
    assert third.page.returned == 5 and third.page.next_cursor is None
    assert third.page.total_rows == 25
    raises(
        ErrorCode.INVALID_CURSOR,
        lambda: app.query_sql(
            as_("ana"), QuerySqlRequest(sql="SELECT 2", cursor=first.page.next_cursor)
        ),
    )
    raises(
        ErrorCode.INVALID_CURSOR,
        lambda: app.query_sql(as_("mo"), QuerySqlRequest(cursor=first.page.next_cursor)),
    )
    raises(
        ErrorCode.INVALID_CURSOR,
        lambda: app.query_semantic(as_("ana"), QuerySemanticRequest(cursor=first.page.next_cursor)),
    )


def test_max_rows_stops_pages_and_marks_truncation(
    make_app: MakeApp, demo_config: LoadedConfig
) -> None:
    app, sink = make_app(config=with_project(demo_config, limits={"max_rows": 12}))
    first = app.query_sql(
        as_("ana"),
        QuerySqlRequest(sql="SELECT id FROM orders ORDER BY id", source="shop", page_size=10),
    )
    second = app.query_sql(as_("ana"), QuerySqlRequest(cursor=first.page.next_cursor))
    assert second.page.returned == 2 and second.annotations.truncated
    assert second.annotations.truncated_reason == "max_rows"
    assert second.page.next_cursor is None and sink.events[-1].truncated


def test_role_limits_only_narrow(demo_config: LoadedConfig, make_app: MakeApp) -> None:
    roles = dict(demo_config.policies.roles)
    roles["analyst"] = roles["analyst"].model_copy(
        update={"limits": RoleLimits(max_rows=5, statement_timeout_s=999)}
    )
    roles["marketing"] = roles["marketing"].model_copy(
        update={"limits": RoleLimits(max_rows=50_000, statement_timeout_s=2)}
    )
    policies = demo_config.policies.model_copy(update={"roles": roles})
    app, _ = make_app(config=dataclasses.replace(demo_config, policies=policies))
    assert app.limits_for("analyst").max_rows == 5
    assert app.limits_for("analyst").statement_timeout_s == 10
    assert app.limits_for("marketing").max_rows == 1000
    assert app.limits_for("marketing").statement_timeout_s == 2
    assert app.limits_for("unknown-role").max_rows == 1000
    result = app.query_sql(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders"))
    assert result.page.returned == 5 and result.annotations.truncated


def test_role_statement_timeout_reaches_the_connectors(
    demo_config: LoadedConfig, make_app: MakeApp
) -> None:
    roles = dict(demo_config.policies.roles)
    roles["marketing"] = roles["marketing"].model_copy(
        update={"limits": RoleLimits(statement_timeout_s=0.5)}
    )
    policies = demo_config.policies.model_copy(update={"roles": roles})
    app, _ = make_app(config=dataclasses.replace(demo_config, policies=policies))
    slow = (
        "SELECT count(*) AS n FROM ad_spend_daily a, ad_spend_daily b, ad_spend_daily c,"
        " ad_spend_daily d"
    )
    err = raises(
        ErrorCode.TIMEOUT,
        lambda: app.query_sql(as_("mo"), QuerySqlRequest(sql=slow, source="marketing")),
    )
    assert err.family is ErrorFamily.LIMIT_EXCEEDED


# ---------------------------------------------------------------- semantic and explain


def test_semantic_query_and_unresolved_names(make_app: MakeApp) -> None:
    app, sink = make_app()
    result = app.query_semantic(as_("ana"), QuerySemanticRequest(metrics=["revenue"]))
    assert result.page.returned == 1
    event = sink.events[-1]
    assert event.mode is QueryMode.SEMANTIC and event.semantic is not None
    assert event.semantic["metrics"] == ["revenue"]
    assert event.relations == ["shop.default.main.order_items", "shop.default.main.orders"]
    raises(
        ErrorCode.UNKNOWN_METRIC,
        lambda: app.query_semantic(as_("ana"), QuerySemanticRequest(metrics=["revnue"])),
    )
    assert sink.events[-1].unresolved == ["revnue"]
    raises(  # explicitly denied for marketing, so it is invisible: unknown, not denied
        ErrorCode.UNKNOWN_METRIC,
        lambda: app.query_semantic(as_("mo"), QuerySemanticRequest(metrics=["gross_margin"])),
    )


def test_semantic_cursor_replays_the_original_spec(make_app: MakeApp) -> None:
    app, _ = make_app()
    spec = {"metrics": ["revenue"], "dimensions": ["orders.order_date"], "time_grain": "month"}
    whole = app.query_semantic(as_("ana"), QuerySemanticRequest.model_validate(spec))
    total = whole.page.returned
    assert total > 10 and not whole.page.has_more
    first = app.query_semantic(
        as_("ana"), QuerySemanticRequest.model_validate({**spec, "page_size": 10})
    )
    assert first.page.next_cursor
    second = app.query_semantic(as_("ana"), QuerySemanticRequest(cursor=first.page.next_cursor))
    assert second.page.offset == 10 and second.page.returned == total - 10
    assert first.rows + second.rows == whole.rows
    raises(
        ErrorCode.INVALID_CURSOR,
        lambda: app.query_semantic(
            as_("ana"),
            QuerySemanticRequest(metrics=["gross_margin"], cursor=first.page.next_cursor),
        ),
    )


def test_explain_shows_fragments_policies_and_lineage(make_app: MakeApp) -> None:
    app, sink = make_app()
    exp_ = app.explain_query(
        as_("mo"), ExplainQueryRequest(semantic=SemanticQuerySpec(metrics=["revenue"]))
    )
    assert exp_.mode is QueryMode.SEMANTIC and not exp_.federated
    # mo cannot discover shop: its scans show as the datasets that read them, with the
    # names of the row rules but no predicates or backend SQL (security review F6)
    rules = {p.relation: p.row_rules for p in exp_.policies}
    assert rules == {
        "semantic.default.commerce.order_items": ["region_order_items"],
        "semantic.default.commerce.orders": ["region_orders"],
    }
    assert all(p.row_predicate is None for p in exp_.policies)
    assert "main.orders" not in exp_.fragments[0].sql
    assert [line.output for line in exp_.lineage] == ["revenue"]
    own = app.explain_query(
        as_("mo"), ExplainQueryRequest(sql="SELECT id FROM campaigns", source="marketing")
    )
    (policy,) = own.policies  # a relation mo may discover: the predicate is shown
    assert policy.relation == "marketing.default.main.campaigns"
    assert policy.row_predicate is not None and "'EMEA'" in policy.row_predicate
    assert exp_.next_steps[0].tool == "query_semantic"
    event = sink.events[-2]
    assert event.row_rules == ["region_order_items", "region_orders"]
    assert event.rows_returned is None

    fed = app.explain_query(
        as_("ada"),
        ExplainQueryRequest(sql="SELECT o.id FROM shop.orders o JOIN marketing.campaigns c ON 1=1"),
    )
    assert fed.federated and {f.source for f in fed.fragments} == {"shop", "marketing"}
    assert all(f.row_cap for f in fed.fragments) and fed.remainder_sql


# ---------------------------------------------------------------- discovery


def test_listing_is_filtered_by_role(make_app: MakeApp) -> None:
    app, _ = make_app()
    ana = {e.name: e for e in app.list_namespace(as_("ana"), ListNamespaceRequest()).entries}
    mo = {e.name for e in app.list_namespace(as_("mo"), ListNamespaceRequest()).entries}
    gus = {e.name: e for e in app.list_namespace(as_("gus"), ListNamespaceRequest()).entries}
    assert set(ana) == {"shop", "semantic"} and mo == {"marketing", "semantic"}
    assert ana["semantic"].queryable and set(gus) == {"semantic"}
    assert not gus["semantic"].queryable
    assert ana["shop"].status == "ok" and not ana["shop"].truncated
    raises(
        ErrorCode.UNKNOWN_SOURCE,
        lambda: app.list_namespace(as_("ana"), ListNamespaceRequest(path="marketing")),
    )
    raises(
        ErrorCode.INVALID_REQUEST,
        lambda: app.list_namespace(as_("ana"), ListNamespaceRequest(path='shop."')),
    )


def test_listing_pages_with_cursors_and_filters(make_app: MakeApp) -> None:
    app, _ = make_app()
    path = "shop.default.main"
    first = app.list_namespace(as_("ana"), ListNamespaceRequest(path=path, page_size=3))
    assert first.total == 4 and len(first.entries) == 3 and first.next_cursor
    assert first.next_steps[0].tool == "describe_relation"
    rest = app.list_namespace(as_("ana"), ListNamespaceRequest(cursor=first.next_cursor))
    assert [e.name for e in rest.entries] == ["products"] and rest.next_cursor is None
    found = app.list_namespace(as_("ana"), ListNamespaceRequest(path=path, search="ORDER"))
    assert [e.name for e in found.entries] == ["order_items", "orders"]


def test_describe_physical_relation(make_app: MakeApp) -> None:
    app, _ = make_app()
    desc = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="shop.default.main.customers")
    )
    access = {c.name: c.access for c in desc.columns}
    assert access["email"] == "masked" and access["id"] == "clear" and desc.queryable
    products = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="shop.default.main.products", detail="detailed")
    )
    assert [c.name for c in products.columns][-1] == "unit_cost"
    assert {c.name: c.access for c in products.columns}["unit_cost"] == "denied"
    preview = products.next_steps[0]
    assert preview.tool == "query_sql" and "unit_cost" not in str(preview.arguments["sql"])
    preview_rows = app.query_sql(
        as_("ana"),
        QuerySqlRequest(sql=str(preview.arguments["sql"]), source=str(preview.arguments["source"])),
    )
    assert preview_rows.page.returned == 10  # the suggested call works for the role
    raises(  # marketing cannot discover shop: hidden is unknown
        ErrorCode.UNKNOWN_RELATION,
        lambda: app.describe_relation(
            as_("mo"), DescribeRelationRequest(name="shop.default.main.customers")
        ),
    )


def test_describe_metric_and_dataset(make_app: MakeApp) -> None:
    app, _ = make_app()
    metric = app.describe_relation(as_("ana"), DescribeRelationRequest(name="revenue"))
    assert metric.metric is not None
    assert {"orders.order_date", "orders.status", "products.category"} <= set(
        metric.metric.dimensions
    )
    assert "products.unit_cost" not in metric.metric.dimensions  # hidden in the model
    assert "orders.order_date" in metric.metric.time_dimensions
    assert "month" in metric.metric.time_grains
    assert metric.next_steps[0].arguments == {"metrics": ["commerce.revenue"]}
    mo_metric = app.describe_relation(as_("mo"), DescribeRelationRequest(name="revenue"))
    assert mo_metric.metric is not None
    assert "customers.region" in mo_metric.metric.dimensions
    assert not {"customers.id", "customers.name", "customers.email"} & set(
        mo_metric.metric.dimensions
    )  # fields excluded by marketing's grant
    dataset = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="semantic.default.commerce.orders")
    )
    assert [c.name for c in dataset.columns] == ["id", "customer_id", "order_date", "status"]
    assert dataset.primary_key == ["id"]


def test_search_marks_queryable_hits(make_app: MakeApp) -> None:
    app, _ = make_app()
    hits = app.search_glossary(as_("mo"), SearchGlossaryRequest(query="revenue")).hits
    by_name = {h.name: h.queryable for h in hits}
    assert by_name["semantic.default.commerce.revenue"] is True
    assert "semantic.default.commerce.gross_margin" not in by_name  # denied: invisible
    guest = app.search_glossary(as_("gus"), SearchGlossaryRequest(query="revenue")).hits
    assert guest and not any(h.queryable for h in guest)
    app_off, _ = make_app(search=None)
    raises(
        ErrorCode.INVALID_REQUEST,
        lambda: app_off.search_glossary(as_("ana"), SearchGlossaryRequest(query="x")),
    )


def test_explain_and_audit_grants_delegate(make_app: MakeApp) -> None:
    app, sink = make_app()
    out = app.explain_grants(
        as_("ada"), ExplainGrantsRequest(object="shop.default.main.orders", principal="ana")
    )
    assert out.subject == "ana" and sink.events[-1].on_behalf_of == "ana"
    assert sink.events[-1].objects == ["shop.default.main.orders"]
    err = raises(
        ErrorCode.PRIVILEGE_DENIED,
        lambda: app.explain_grants(as_("ana"), ExplainGrantsRequest(principal="mo")),
    )
    assert err.family is ErrorFamily.AUTH and sink.events[-1].outcome == "denied"
    assert app.audit_grants(as_("ada"), AuditGrantsRequest()).entries
    raises(ErrorCode.PRIVILEGE_DENIED, lambda: app.audit_grants(as_("ana"), AuditGrantsRequest()))


# ---------------------------------------------------------------- dispatch and failure modes


def test_call_validates_arguments_and_audits_refusals(make_app: MakeApp) -> None:
    app, sink = make_app()
    result = app.call("whoami", as_("ana"), {})
    assert result.model_dump()["subject"] == "ana"
    err = raises(ErrorCode.INVALID_REQUEST, lambda: app.call("query_sql", as_("ana"), {"sql": 5}))
    assert err.details["errors"] and "sql" in err.message
    event = sink.events[-1]
    assert event.outcome == "error" and event.principal is not None
    assert err.to_detail().query_id == event.query_id
    raises(ErrorCode.INVALID_REQUEST, lambda: app.call("whoami", as_("ana"), {"subject": "ada"}))
    raises(ErrorCode.INVALID_REQUEST, lambda: app.call("drop_table", as_("ana"), {}))
    raises(ErrorCode.INVALID_REQUEST, lambda: app.call("query_semantic", as_("ana"), {}))


def test_retired_tools_name_their_replacement(
    make_app: MakeApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("warded.service.RETIRED_TOOLS", {"list_tables": "list_namespace"})
    app, sink = make_app()
    err = raises(ErrorCode.TOOL_RETIRED, lambda: app.call("list_tables", as_("ana"), {}))
    assert (
        err.details == {"replacement": "list_namespace"} and sink.events[-1].tool == "list_tables"
    )


class ExplodingExecutor:
    """Fault injection: a driver failure with a secret in its message."""

    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        raise RuntimeError("password=hunter2 in a driver message")


def test_unexpected_exceptions_become_internal_error(make_app: MakeApp) -> None:
    app, sink = make_app(executor=ExplodingExecutor())
    err = raises(
        ErrorCode.INTERNAL_ERROR,
        lambda: app.query_sql(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders")),
    )
    assert "hunter2" not in err.to_detail().model_dump_json()
    assert sink.events[-1].outcome == "error" and sink.events[-1].stage == "internal"


class BrokenSink:
    """Fault injection: an audit sink whose disk is full."""

    def emit(self, event: object) -> None:
        raise OSError("disk full")

    def close(self) -> None:
        return None


def test_required_audit_fails_closed(make_app: MakeApp, demo_config: LoadedConfig) -> None:
    app, _ = make_app(audit=BrokenSink())
    raises(ErrorCode.INTERNAL_ERROR, lambda: app.whoami(as_("ana"), WhoAmIRequest()))
    raises(  # a query result is never returned without its audit record
        ErrorCode.INTERNAL_ERROR,
        lambda: app.query_sql(as_("ana"), QuerySqlRequest(sql="SELECT 1 AS one")),
    )
    relaxed, _ = make_app(
        config=with_project(demo_config, audit={"required": False}), audit=BrokenSink()
    )
    assert relaxed.whoami(as_("ana"), WhoAmIRequest()).subject == "ana"


def test_audit_sink_can_be_swapped(make_app: MakeApp) -> None:
    app, first = make_app()
    second = MemorySink()
    app.audit_sink = second
    app.whoami(as_("ana"), WhoAmIRequest())
    assert not first.events and len(second.events) == 1


def test_admission_is_bounded_per_principal(make_app: MakeApp, demo_config: LoadedConfig) -> None:
    config = with_project(demo_config, limits={"max_concurrent_per_principal": 1})
    inner: list[WardedError] = []
    holder: dict[str, Warded] = {}

    class ReentrantExecutor:
        """Fault injection: a query that starts another query while it runs."""

        def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
            try:
                holder["app"].query_sql(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders"))
            except WardedError as exc:
                inner.append(exc)
            return RawResult(columns=(), rows=[], has_more=False, truncated=False)

    app, _ = make_app(config=config, executor=ReentrantExecutor())
    holder["app"] = app
    app.query_sql(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders"))
    (busy,) = inner
    assert busy.code is ErrorCode.BUSY and busy.retry_after_s and busy.spec.retryable
    assert busy.details["scope"] == "principal"
    assert app.query_sql(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders")) is not None


def test_admission_is_bounded_globally(make_app: MakeApp, demo_config: LoadedConfig) -> None:
    config = with_project(demo_config, limits={"max_concurrent_queries": 1})
    started, release = threading.Event(), threading.Event()

    class BlockingExecutor:
        """Fault injection: a query that holds its slot until released."""

        def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
            started.set()
            release.wait(5)
            return RawResult(columns=(), rows=[], has_more=False, truncated=False)

    app, _ = make_app(config=config, executor=BlockingExecutor())
    worker = threading.Thread(
        target=app.query_sql, args=(as_("ana"), QuerySqlRequest(sql="SELECT id FROM orders"))
    )
    worker.start()
    try:
        assert started.wait(5)
        err = raises(
            ErrorCode.BUSY,
            lambda: app.query_sql(as_("mo"), QuerySqlRequest(sql="SELECT id FROM campaigns")),
        )
        assert err.details["scope"] == "server"
        assert app.whoami(as_("mo"), WhoAmIRequest()).subject == "mo"  # discovery is not admitted
    finally:
        release.set()
        worker.join(5)


def test_health_lint_and_close(make_app: MakeApp) -> None:
    app, _ = make_app()
    health = app.health()
    assert health["sources"] == {"shop": "ok", "marketing": "ok"}
    assert not [f for f in app.lint() if f.severity == "error"]
    app.close()
    app.close()
