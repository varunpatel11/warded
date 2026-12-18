"""WP-4 unit tests beyond the acceptance set: grants, rules, masks, govern's defences,
explain, audit and lint, all against the fake demo catalog and hand-built IR."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import duckdb
import pytest
import sqlglot
from sqlglot import exp

import warded.sql as wsql
from support.demo_catalog import FakeCatalog
from warded.config import LoadedConfig
from warded.config.models import Grant, MaskSpec, PoliciesFile, RowRuleSpec
from warded.context import CallContext, Principal
from warded.contracts import AuditGrantsRequest, ExplainGrantsRequest
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.ir import BoundQuery, RequestedObject, ScanRef, SemanticTrace, verify_seal
from warded.policy import PolicyEngineImpl, build_policy_engine
from warded.policy.grants import decide, discoverable, most_specific_grant
from warded.policy.masks import mask_expression
from warded.policy.rules import compile_rule, explain_rule
from warded.sql import qualify as wqualify
from warded.types import (
    Address,
    DataType,
    MaskKind,
    NamespacePath,
    Privilege,
    QueryMode,
    Relation,
    RelationKind,
    Surface,
)

Ctx = Callable[..., CallContext]
P = NamespacePath.parse
A = Address.parse

CUSTOMERS = A("shop.default.main.customers")
ORDERS = A("shop.default.main.orders")
ORDER_ITEMS = A("shop.default.main.order_items")
PRODUCTS = A("shop.default.main.products")
CAMPAIGNS = A("marketing.default.main.campaigns")
REVENUE = A("semantic.default.commerce.revenue")


def _engine(cfg: LoadedConfig, catalog: FakeCatalog | None = None) -> PolicyEngineImpl:
    return PolicyEngineImpl(cfg, catalog or FakeCatalog(), registry=None)  # type: ignore[arg-type]


def _variant(cfg: LoadedConfig, edit: Callable[[dict[str, Any]], None]) -> LoadedConfig:
    data = cfg.policies.model_dump(mode="json", exclude_none=True)
    edit(data)
    return replace(cfg, policies=PoliciesFile.model_validate(data))


def _ctx(principal: Principal, role: str) -> CallContext:
    return CallContext(
        query_id="q",
        principal=principal,
        role=role,
        surface=Surface.PYTHON,
        tool="test",
        deadline=time.monotonic() + 30,
    )


def _bound(
    sql: str,
    scans: dict[str, Address],
    *,
    dialect: str = "sqlite",
    pinned: str | None = "shop",
    requested: tuple[RequestedObject, ...] | None = None,
    semantic: bool = False,
) -> BoundQuery:
    ast = sqlglot.parse_one(sql, read=dialect)
    assert isinstance(ast, exp.Query)
    refs = {sid: ScanRef(sid, addr, sid) for sid, addr in scans.items()}
    if requested is None:
        requested = tuple(RequestedObject(a, RelationKind.TABLE) for a in set(scans.values()))
    trace = (
        SemanticTrace(
            model=P("semantic.default.commerce"),
            metrics=(REVENUE,),
            dimensions=(),
            time_grain=None,
            legs=(),
        )
        if semantic
        else None
    )
    return BoundQuery(
        mode=QueryMode.SEMANTIC if semantic else QueryMode.SQL,
        ast=ast,
        dialect=dialect,
        scans=refs,
        requested=requested,
        pinned_source=None if semantic else pinned,
        semantic=trace,
    )


def _code(exc: pytest.ExceptionInfo[WardedError]) -> ErrorCode:
    return exc.value.code


# =========================================================================== grants


def test_wildcard_covers_root_and_a_narrower_grant_decides() -> None:
    grants = [
        Grant(path="*", privileges=[Privilege.DISCOVER]),
        Grant(path="shop", privileges=[Privilege.QUERY]),
    ]
    assert decide(grants, NamespacePath(), Privilege.DISCOVER)
    assert decide(grants, P("shop.default.main.orders"), Privilege.QUERY)
    assert decide(grants, P("shop.default.main.orders"), Privilege.DISCOVER)  # query => discover
    assert not decide(grants, P("marketing.default.main.campaigns"), Privilege.QUERY)
    assert not decide(grants, P("shop"), Privilege.AUDIT)


def test_ancestors_of_a_discoverable_node_are_discoverable() -> None:
    grants = [Grant(path="shop.default.main.orders", privileges=[Privilege.DISCOVER])]
    assert discoverable(grants, P("shop")) and discoverable(grants, NamespacePath())
    assert not discoverable(grants, P("shop.default.main.customers"))
    assert not discoverable(grants, P("marketing"))


def test_duplicate_paths_resolve_to_fewer_privileges_and_bad_paths_admit_nothing() -> None:
    grants = [
        Grant(path="shop", privileges=[Privilege.DISCOVER, Privilege.QUERY]),
        Grant(path="shop", privileges=[Privilege.DISCOVER]),
    ]
    assert most_specific_grant(grants, P("shop.default")) is grants[1]
    assert not decide(
        [Grant(path='shop."x', privileges=[Privilege.QUERY])], P("shop"), Privilege.QUERY
    )
    assert not decide([], P("shop"), Privilege.DISCOVER)


# =========================================================================== rules

PRINCIPAL = Principal(
    subject="u1",
    roles=("r",),
    groups=("g1", "g2"),
    attributes={"regions": ("EMEA", "APAC"), "none": (), "name": "O'Brien"},
)


def _compile(spec: dict[str, Any], named: dict[str, Any] | None = None) -> exp.Expr | None:
    return compile_rule(
        RowRuleSpec.model_validate(spec),
        principal=PRINCIPAL,
        relation=CUSTOMERS,
        parent_scan=lambda a: exp.select(exp.Star()).from_(
            sqlglot.parse_one("SELECT * FROM main.parent AS __warded_t").find(exp.Table)
        ),
        named={k: RowRuleSpec.model_validate(v) for k, v in (named or {}).items()},
    )


def _sql(spec: dict[str, Any], named: dict[str, Any] | None = None) -> str:
    compiled = _compile(spec, named)
    assert compiled is not None
    return compiled.sql(dialect="duckdb")


def test_rule_primitives_bind_literals() -> None:
    assert _sql({"attribute_equals": {"column": "region", "attribute": "regions"}}) == (
        "__warded_t.region IN ('EMEA', 'APAC')"
    )
    assert _sql({"attribute_equals": {"column": "region", "attribute": "none"}}) == "FALSE"
    assert _sql({"attribute_equals": {"column": "name", "attribute": "name"}}) == (
        "__warded_t.name = 'O''Brien'"
    )
    assert _sql({"subject_equals": {"column": "owner"}}) == "__warded_t.owner = 'u1'"
    assert _sql({"group_in": {"column": "team"}}) == "__warded_t.team IN ('g1', 'g2')"
    assert _sql({"deny_all": True}) == "FALSE"
    assert _compile({"allow_all": True}) is None


def test_sql_rules_bind_placeholders_as_literals() -> None:
    sql = _sql({"sql": "region IN (:regions) AND owner = :subject AND n = :name"})
    assert "__warded_t.region IN ('EMEA', 'APAC')" in sql
    assert "__warded_t.owner = 'u1'" in sql and "'O''Brien'" in sql
    assert _sql({"sql": "region IN (:none)"}) == "(FALSE)"
    with pytest.raises(WardedError) as exc:
        _compile({"sql": "region = :missing"})
    assert _code(exc) is ErrorCode.ATTRIBUTE_MISSING
    with pytest.raises(WardedError) as exc:
        _compile({"sql": "SELECT 1"})
    assert _code(exc) is ErrorCode.CONFIG_INVALID


def test_combinators_fail_closed() -> None:
    assert _compile({"any_of": [{"allow_all": True}, {"deny_all": True}]}) is None
    assert _sql({"any_of": []}) == "FALSE"
    assert _sql({"all_of": []}) == "FALSE"
    assert _sql({"all_of": [{"allow_all": True}, {"subject_equals": {"column": "o"}}]}) == (
        "__warded_t.o = 'u1'"
    )
    with pytest.raises(WardedError) as exc:  # every attribute a rule uses is required
        _compile(
            {
                "any_of": [
                    {"allow_all": True},
                    {"attribute_equals": {"column": "r", "attribute": "x"}},
                ]
            }
        )
    assert _code(exc) is ErrorCode.ATTRIBUTE_MISSING


def test_use_and_via() -> None:
    named = {"mine": {"subject_equals": {"column": "owner"}}, "loop": {"use": "loop"}}
    assert _sql({"use": "mine"}, named) == "__warded_t.owner = 'u1'"
    for bad in ({"use": "nope"}, {"use": "loop"}):
        with pytest.raises(WardedError) as exc:
            _compile(bad, named)
        assert _code(exc) is ErrorCode.CONFIG_INVALID
    via = _sql(
        {
            "via": {
                "column": ["a", "b"],
                "parent": "shop.default.main.orders",
                "parent_column": ["x", "y"],
            }
        }
    )
    assert (
        via
        == "(__warded_t.a, __warded_t.b) IN (SELECT __warded_t.x, __warded_t.y FROM main.parent AS __warded_t)"
    )
    with pytest.raises(WardedError) as exc:
        _compile(
            {
                "via": {
                    "column": "c",
                    "parent": "marketing.default.main.campaigns",
                    "parent_column": "id",
                }
            }
        )
    assert _code(exc) is ErrorCode.CONFIG_INVALID


def test_explain_rule_reports_values_and_results() -> None:
    def view(spec: dict[str, Any]) -> Any:
        return explain_rule(
            RowRuleSpec.model_validate(spec), name="r", principal=PRINCIPAL, relation=CUSTOMERS
        )

    missing = view({"attribute_equals": {"column": "region", "attribute": "region"}})
    assert missing.result == "denied" and missing.tree["missing"] is True
    assert view({"attribute_equals": {"column": "region", "attribute": "none"}}).result == "no_rows"
    assert view({"allow_all": True}).result == "all_rows"
    listed = view({"attribute_equals": {"column": "region", "attribute": "regions"}})
    assert listed.result == "filter" and listed.tree["value"] == ["EMEA", "APAC"]
    assert listed.predicate == "region IN ('EMEA', 'APAC')"


# =========================================================================== masks


def _mask_values(spec: MaskSpec, values: list[Any], data_type: DataType) -> list[Any]:
    expr = mask_expression(exp.column("v", table="t"), spec, data_type=data_type)
    rows = ", ".join(f"({exp.convert(v).sql()})" for v in values)
    sql = f"SELECT {expr.sql(dialect='duckdb')} FROM (VALUES {rows}) AS t(v)"
    return [r[0] for r in duckdb.sql(sql).fetchall()]


def test_mask_kinds() -> None:
    column = exp.column("email", table="__warded_t")
    assert (
        mask_expression(column, MaskSpec(kind=MaskKind.REDACT), data_type=DataType.STRING).sql()
        == "'***'"
    )
    assert mask_expression(
        column, MaskSpec(kind=MaskKind.NULL), data_type=DataType.INTEGER
    ).sql() == ("CAST(NULL AS BIGINT)")
    partial = MaskSpec(kind=MaskKind.PARTIAL, keep_last=4)
    assert _mask_values(partial, ["abc", "abcdefgh", None], DataType.STRING) == [
        "***",
        "***efgh",
        "***",
    ]
    band = MaskSpec(kind=MaskKind.BAND, width=10)
    assert _mask_values(band, [15, -15, 0], DataType.INTEGER) == [10.0, -20.0, 0.0]
    upper = MaskSpec(kind=MaskKind.EXPRESSION, sql="upper({column})")
    assert _mask_values(upper, ["ab"], DataType.STRING) == ["AB"]
    hashed = mask_expression(column, MaskSpec(kind=MaskKind.HASH), data_type=DataType.STRING)
    assert "email" in hashed.sql()


# =========================================================================== engine basics


def test_active_role(demo_config: LoadedConfig, principals: dict[str, Principal]) -> None:
    engine = _engine(demo_config)
    assert engine.active_role(principals["ada"], None) == "admin"
    assert engine.active_role(principals["ada"], "analyst") == "analyst"
    for principal, role in ((principals["ana"], "admin"), (Principal("nobody", ()), None)):
        with pytest.raises(WardedError) as exc:
            engine.active_role(principal, role)
        assert _code(exc) is ErrorCode.ROLE_NOT_ASSIGNED


def test_can_denies_a_role_the_principal_does_not_hold(
    demo_config: LoadedConfig, principals: dict[str, Principal]
) -> None:
    engine = _engine(demo_config)
    forged = _ctx(principals["ana"], "admin")
    assert not engine.can(forged, P("marketing"), Privilege.DISCOVER)
    assert not engine.can_query_source(forged, "marketing")


def test_source_gate_and_guest(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine = _engine(demo_config)
    ana, gus = make_ctx("ana"), make_ctx("gus")
    assert engine.can_query_source(ana, "shop")
    assert not engine.can_query_source(ana, "marketing")
    assert not engine.can_query_source(ana, "semantic")
    assert engine.can(gus, P("semantic.default.commerce.revenue"), Privilege.DISCOVER)
    assert not engine.can(gus, P("semantic.default.commerce.revenue"), Privilege.QUERY)
    assert not engine.can_query_source(gus, "shop")


def test_scan_policies_per_role_and_path(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, catalog = _engine(demo_config), FakeCatalog()
    ana, mo, ada = make_ctx("ana"), make_ctx("mo"), make_ctx("ada")
    sql_products = engine.scan_policy(ana, catalog.get(PRODUCTS), path="sql")
    assert sql_products.denied_columns == ("unit_cost",)
    semantic_products = engine.scan_policy(ana, catalog.get(PRODUCTS), path="semantic")
    assert "unit_cost" in [c.name for c in semantic_products.visible_columns]

    customers = engine.scan_policy(mo, catalog.get(CUSTOMERS), path="semantic")
    assert customers.masks["email"].kind is MaskKind.REDACT and customers.filtered
    assert customers.row_predicate is not None
    assert customers.row_predicate.sql(dialect="duckdb") == "__warded_t.region = 'EMEA'"
    items = engine.scan_policy(mo, catalog.get(ORDER_ITEMS), path="semantic")
    assert items.row_predicate is not None
    nested = items.row_predicate.sql(dialect="duckdb")
    assert nested.count("IN (SELECT") == 2 and "'EMEA'" in nested

    admin = engine.scan_policy(ada, catalog.get(CUSTOMERS), path="sql")
    assert not admin.masks and not admin.filtered and admin.row_rules[0].name == "admin_all_rows"


def test_required_relation_without_rule_and_missing_attribute(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    cfg = _variant(demo_config, lambda d: d["roles"]["analyst"].pop("row_filters"))
    engine, catalog, ana = _engine(cfg), FakeCatalog(), make_ctx("ana")
    with pytest.raises(WardedError) as exc:
        engine.scan_policy(ana, catalog.get(CUSTOMERS), path="sql")
    assert _code(exc) is ErrorCode.ROW_POLICY_MISSING
    assert not engine.scan_policy(ana, catalog.get(ORDERS), path="sql").filtered  # optional

    engine = _engine(demo_config)
    no_region = _ctx(Principal("mx", ("marketing",)), "marketing")
    with pytest.raises(WardedError) as exc:
        engine.scan_policy(no_region, catalog.get(CAMPAIGNS), path="sql")
    assert _code(exc) is ErrorCode.ATTRIBUTE_MISSING
    explained = engine.explain_grants(no_region, ExplainGrantsRequest(object=str(CAMPAIGNS)))
    assert explained.verdict == "attribute_missing"
    empty = _ctx(Principal("me", ("marketing",), attributes={"region": ()}), "marketing")
    assert (
        engine.explain_grants(empty, ExplainGrantsRequest(object=str(CAMPAIGNS))).verdict
        == "no_rows"
    )


def test_restricted_tags_hide_columns_unless_unhidden(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    cfg = _variant(
        demo_config, lambda d: d["column_tags"].update({"*.*.*.customers.name": ["secret"]})
    )
    engine, catalog = _engine(cfg), FakeCatalog()
    analyst = engine.scan_policy(make_ctx("ana"), catalog.get(CUSTOMERS), path="sql")
    assert analyst.hidden_column_count == 1
    assert "name" not in [c.name for c in analyst.visible_columns]
    admin = engine.scan_policy(make_ctx("ada"), catalog.get(CUSTOMERS), path="sql")
    assert "name" in [c.name for c in admin.visible_columns]
    ana = make_ctx("ana")
    with pytest.raises(WardedError) as exc:
        engine.govern(ana, _bound('SELECT "c"."name" FROM __warded_s1 AS "c"', {"s1": CUSTOMERS}))
    assert exc.value.family is ErrorFamily.COLUMN_DENIED


# =========================================================================== govern defences


def test_govern_admits_scans_the_binder_did_not_request(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine, mo = _engine(demo_config), make_ctx("mo")
    bound = _bound(
        'SELECT "c"."id" FROM __warded_s1 AS "c"', {"s1": CUSTOMERS}, requested=(), pinned=None
    )
    with pytest.raises(WardedError) as exc:
        engine.govern(mo, bound)
    assert _code(exc) is ErrorCode.UNKNOWN_RELATION  # hidden from marketing, so unknown


def test_govern_gates_the_pinned_source_even_without_tables(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    """Security review F2: SQL is a capability of the source, whatever it names."""
    engine = _engine(demo_config)
    with pytest.raises(WardedError) as hidden:  # marketing cannot even discover shop
        engine.govern(make_ctx("mo"), _bound("SELECT 1 AS x", {}, pinned="shop"))
    assert _code(hidden) is ErrorCode.UNKNOWN_SOURCE
    with pytest.raises(WardedError) as no_sql:  # the guest role has no SQL source at all
        engine.govern(make_ctx("gus"), _bound("SELECT 1 AS x", {}, pinned=None))
    assert _code(no_sql) is ErrorCode.RELATION_DENIED
    assert engine.govern(make_ctx("ana"), _bound("SELECT 1 AS x", {}, pinned="shop"))


def test_govern_refuses_a_table_shadowed_only_by_an_out_of_scope_cte(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    """Security review F1: a CTE defined in a subquery does not shadow a table outside
    it, so a physical name left there is unbound and must never reach a backend."""
    engine, ana = _engine(demo_config), make_ctx("ana")
    sql = (
        'SELECT * FROM (WITH __wardedcte_1 AS (SELECT 1 AS id) SELECT * FROM __wardedcte_1) AS "t"'
        ", __wardedcte_1"
    )
    with pytest.raises(WardedError) as exc:
        engine.govern(ana, _bound(sql, {}, dialect="duckdb"))
    assert _code(exc) is ErrorCode.INTERNAL_ERROR
    written = "WITH c AS (SELECT 1 AS id) SELECT * FROM c"  # a CTE name the binder did not rename
    with pytest.raises(WardedError) as kept:
        engine.govern(ana, _bound(written, {}, dialect="duckdb"))
    assert _code(kept) is ErrorCode.INTERNAL_ERROR


def test_govern_refuses_unbound_tables_and_dangling_scan_refs(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine, ana = _engine(demo_config), make_ctx("ana")
    for sql, scans in (
        ('SELECT * FROM __warded_s1 AS "c", main.customers AS x', {"s1": CUSTOMERS}),
        ('SELECT * FROM __warded_s2 AS "c"', {"s1": CUSTOMERS}),
        ("SELECT * FROM '/etc/passwd'", {}),
    ):
        with pytest.raises(WardedError) as exc:
            engine.govern(ana, _bound(sql, scans, dialect="duckdb"))
        assert _code(exc) is ErrorCode.INTERNAL_ERROR


def test_govern_rechecks_the_pinned_source(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, ada = _engine(demo_config), make_ctx("ada")
    bound = _bound('SELECT * FROM __warded_s1 AS "c"', {"s1": CAMPAIGNS}, pinned="shop")
    with pytest.raises(WardedError) as exc:
        engine.govern(ada, bound)
    assert _code(exc) is ErrorCode.CROSS_SOURCE_DENIED


def test_scan_column_check_holds_without_qualification(
    demo_config: LoadedConfig, make_ctx: Ctx, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defence in depth: even a qualifier that lets everything through cannot read a
    denied column, because govern checks every column read from a scan itself."""
    monkeypatch.setattr(wqualify, "qualify_columns", lambda ast, **_: ast.copy())
    engine, ana = _engine(demo_config), make_ctx("ana")
    outcomes: dict[str, ErrorCode | None] = {}
    for sql in (
        "SELECT unit_cost FROM __warded_s1 AS p",
        "SELECT p.unit_cost FROM __warded_s1 AS p",
        "SELECT id FROM __warded_s1 AS p WHERE unit_cost > 1",
        "SELECT category FROM __warded_s1 AS p GROUP BY category HAVING max(unit_cost) > 5",
        "SELECT t.x FROM (SELECT unit_cost AS x FROM __warded_s1 AS p) AS t",
        "SELECT q.id FROM __warded_s1 AS q WHERE EXISTS (SELECT 1 FROM __warded_s2 AS r WHERE r.unit_cost < q.id)",
    ):
        scans = {"s1": PRODUCTS, "s2": PRODUCTS} if "__warded_s2" in sql else {"s1": PRODUCTS}
        try:
            engine.govern(ana, _bound(sql, scans))
            outcomes[sql] = None
        except WardedError as exc:
            outcomes[sql] = exc.code
    assert all(code is ErrorCode.COLUMN_DENIED for code in outcomes.values()), outcomes
    # an ORDER BY on an output alias that shares a denied column's name is not a read
    engine.govern(
        ana,
        _bound("SELECT id AS unit_cost FROM __warded_s1 AS p ORDER BY unit_cost", {"s1": PRODUCTS}),
    )


def test_masked_outputs_are_flagged_and_the_seal_detects_tampering(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine, ana = _engine(demo_config), make_ctx("ana")
    bound = wsql.bind_sql(
        wsql.guard_sql("SELECT id, email AS e FROM customers", dialect="sqlite", max_rows=10),
        dialect="sqlite",
        catalog=FakeCatalog(),
        pinned_source="shop",
        visible=lambda p: engine.can(ana, p, Privilege.DISCOVER),
        source_gate=lambda s: engine.can_query_source(ana, s),
        input_sql="",
    )
    governed = engine.govern(ana, bound)
    flags = {c.name: c.masked for c in governed.output}
    assert flags == {"id": False, "e": True}
    assert governed.output[1].lineage == ("shop.default.main.customers.email",)
    (scan,) = governed.scans.values()
    scan.select.set("where", exp.true())  # mutate after the seal
    with pytest.raises(WardedError) as exc:
        verify_seal(governed)
    assert _code(exc) is ErrorCode.INTERNAL_ERROR


# =========================================================================== semantic path

ITEMS_SQL = (
    'SELECT SUM("i"."quantity") AS revenue FROM __warded_s1 AS "i"'
    ' LEFT JOIN __warded_s2 AS "o" ON "i"."order_id" = "o"."id"'
    ' LEFT JOIN __warded_s3 AS "c" ON "o"."customer_id" = "c"."id"'
)
SEMANTIC_SCANS = {"s1": ORDER_ITEMS, "s2": ORDERS, "s3": CUSTOMERS}


def _metric(address: Address = REVENUE) -> RequestedObject:
    return RequestedObject(address, RelationKind.METRIC)


def test_semantic_path_applies_data_policies_but_not_raw_grants(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine, mo = _engine(demo_config), make_ctx("mo")
    governed = engine.govern(
        mo,
        _bound(ITEMS_SQL, SEMANTIC_SCANS, dialect="duckdb", requested=(_metric(),), semantic=True),
    )
    customers = governed.scans["s3"]
    assert "'***' AS email" in customers.select.sql(dialect="duckdb")
    assert "'EMEA'" in customers.select.sql(dialect="duckdb")
    assert all(governed.scans[s].policy.filtered for s in SEMANTIC_SCANS)
    verify_seal(governed)

    ana = make_ctx("ana")
    cogs = A("semantic.default.commerce.cost_of_goods")
    governed = engine.govern(
        ana,
        _bound(
            'SELECT SUM("p"."unit_cost") AS c FROM __warded_s1 AS "p"',
            {"s1": PRODUCTS},
            dialect="duckdb",
            requested=(_metric(cogs),),
            semantic=True,
        ),
    )
    assert "unit_cost" in governed.scans["s1"].select.sql()


def test_semantic_admission(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine = _engine(demo_config)
    margin = A("semantic.default.commerce.gross_margin")
    dataset = A("semantic.default.commerce.customers")
    cases = [
        ("mo", (_metric(margin),), ErrorCode.UNKNOWN_METRIC),
        ("gus", (_metric(),), ErrorCode.RELATION_DENIED),
        (
            "mo",
            (_metric(), RequestedObject(dataset, RelationKind.MODEL, columns=frozenset({"email"}))),
            ErrorCode.COLUMN_DENIED,
        ),
        ("mo", (), ErrorCode.INTERNAL_ERROR),
        (
            "ana",
            (RequestedObject(CUSTOMERS, RelationKind.TABLE), _metric()),
            ErrorCode.INTERNAL_ERROR,
        ),
    ]
    for subject, requested, code in cases:
        bound = _bound(
            ITEMS_SQL, SEMANTIC_SCANS, dialect="duckdb", requested=requested, semantic=True
        )
        with pytest.raises(WardedError) as exc:
            engine.govern(make_ctx(subject), bound)
        assert _code(exc) is code, (subject, requested)
    ok = (_metric(), RequestedObject(dataset, RelationKind.MODEL, columns=frozenset({"region"})))
    engine.govern(
        make_ctx("mo"),
        _bound(ITEMS_SQL, SEMANTIC_SCANS, dialect="duckdb", requested=ok, semantic=True),
    )


# =========================================================================== explain, audit


def test_explain_never_confirms_hidden_objects(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, mo = _engine(demo_config), make_ctx("mo")
    hidden = engine.explain_grants(mo, ExplainGrantsRequest(object=str(ORDERS)))
    missing = engine.explain_grants(mo, ExplainGrantsRequest(object="shop.default.main.nope"))
    assert hidden.verdict == missing.verdict == "denied"
    assert hidden.matched_grant is None and not hidden.columns and not hidden.roles_that_allow

    ada = make_ctx("ada")
    for_mo = engine.explain_grants(ada, ExplainGrantsRequest(object=str(ORDERS), principal="mo"))
    assert for_mo.subject == "mo" and for_mo.verdict == "denied"
    assert for_mo.roles_that_allow == ["admin", "analyst"]
    with pytest.raises(WardedError) as exc:
        engine.explain_grants(ada, ExplainGrantsRequest(principal="zzz"))
    assert _code(exc) is ErrorCode.INVALID_REQUEST


def test_explain_columns_nodes_summary_and_discover_only(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    catalog = FakeCatalog(extra=[Relation(address=REVENUE, kind=RelationKind.METRIC)])
    engine, ana = _engine(demo_config, catalog), make_ctx("ana")
    products = engine.explain_grants(ana, ExplainGrantsRequest(object="products"))
    assert {c.name: c.access for c in products.columns}["unit_cost"] == "denied"
    assert products.matched_grant is not None and products.matched_grant.path == str(PRODUCTS)
    assert engine.explain_grants(ana, ExplainGrantsRequest(object="shop")).verdict == "allowed"
    assert engine.explain_grants(ana, ExplainGrantsRequest()).verdict == "allowed"
    guest = engine.explain_grants(make_ctx("gus"), ExplainGrantsRequest(object=str(REVENUE)))
    assert guest.verdict == "discover_only"
    campaigns = engine.explain_grants(make_ctx("mo"), ExplainGrantsRequest(object=str(CAMPAIGNS)))
    (rule,) = campaigns.row_rules
    assert rule.result == "filter" and rule.predicate == "region = 'EMEA'"


def test_audit_grants(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine = _engine(demo_config)
    with pytest.raises(WardedError) as exc:
        engine.audit_grants(make_ctx("ana"), AuditGrantsRequest())
    assert _code(exc) is ErrorCode.PRIVILEGE_DENIED
    assert exc.value.details["privilege"] == "audit"
    report = engine.audit_grants(make_ctx("ada"), AuditGrantsRequest())
    by_key = {(e.role, e.path): e for e in report.entries}
    assert by_key[("analyst", str(PRODUCTS))].columns_excluded == ["unit_cost"]
    shop = by_key[("analyst", "shop")]
    assert shop.columns_masked == {"shop.default.main.customers.email": MaskKind.REDACT}
    assert "allow_all_rows" in shop.flags and shop.principals == ["ada", "ana"]
    admin = by_key[("admin", "*")]
    assert {
        "wildcard_grant",
        "allow_all_rows",
        "unmasked_tagged_column",
        "restricted_tag_allowed",
    } <= set(admin.flags)
    marketing = by_key[("marketing", "marketing")]
    assert {"region_campaigns", "region_ad_spend", "region_attribution"} <= set(marketing.row_rules)
    scoped = engine.audit_grants(make_ctx("ada"), AuditGrantsRequest(path="marketing"))
    assert {e.role for e in scoped.entries} == {"marketing", "admin"}


# =========================================================================== lint


def _codes(cfg: LoadedConfig) -> set[str]:
    return {f.code for f in _engine(cfg).lint()}


def test_lint_flags_broken_policies(demo_config: LoadedConfig) -> None:
    def edit_roles(fn: Callable[[dict[str, Any]], None]) -> LoadedConfig:
        return _variant(demo_config, lambda d: fn(d["roles"]))

    cases: list[tuple[Callable[[dict[str, Any]], None], str]] = [
        (
            lambda r: r["analyst"]["grants"].append(
                {"path": "shop.default.main.nope", "privileges": ["query"]}
            ),
            "POLICY_DANGLING_GRANT",
        ),
        (
            lambda r: r["analyst"]["grants"][1]["columns"].update({"exclude": ["unit_costs"]}),
            "POLICY_GRANT_COLUMN_UNKNOWN",
        ),
        (
            lambda r: r["analyst"]["row_filters"].append(
                {"relation": "shop.default.main.nope", "rule": {"allow_all": True}}
            ),
            "POLICY_DANGLING_RULE",
        ),
        (
            lambda r: r["marketing"]["row_filters"][3].update(
                {"rule": {"attribute_equals": {"column": "regionx", "attribute": "region"}}}
            ),
            "POLICY_RULE_COLUMN_UNKNOWN",
        ),
        (
            lambda r: r["marketing"]["row_filters"][0].update(
                {
                    "rule": {
                        "via": {
                            "column": "id",
                            "parent": "shop.default.main.orders",
                            "parent_column": "customer_id",
                        }
                    }
                }
            ),
            "POLICY_VIA_CYCLE",
        ),
        (
            lambda r: r["marketing"]["row_filters"][3].update(
                {
                    "rule": {
                        "via": {
                            "column": "id",
                            "parent": "shop.default.main.customers",
                            "parent_column": "id",
                        }
                    }
                }
            ),
            "POLICY_VIA_CROSS_SOURCE",
        ),
        (lambda r: r["analyst"].pop("row_filters"), "POLICY_ROW_RULE_MISSING"),
        (
            lambda r: r["analyst"]["grants"].append({"path": "*", "privileges": ["discover"]}),
            "POLICY_WILDCARD_GRANT",
        ),
        (lambda r: r["analyst"].pop("masks"), "POLICY_UNMASKED_TAG"),
        (lambda r: r.update({"empty": {}}), "POLICY_EMPTY_ROLE"),
    ]
    for edit, code in cases:
        assert code in _codes(edit_roles(edit)), code
    no_attrs = _variant(demo_config, lambda d: d["principals"][1].pop("attributes"))
    assert "POLICY_ATTRIBUTE_UNBOUND" in _codes(no_attrs)


def test_build_policy_engine_fails_on_lint_errors(demo_config: LoadedConfig) -> None:
    assert build_policy_engine(demo_config, FakeCatalog(), registry=None) is not None  # type: ignore[arg-type]
    broken = _variant(demo_config, lambda d: d["roles"]["analyst"].pop("row_filters"))
    with pytest.raises(WardedError) as exc:
        build_policy_engine(broken, FakeCatalog(), registry=None)  # type: ignore[arg-type]
    assert _code(exc) is ErrorCode.CONFIG_INVALID
