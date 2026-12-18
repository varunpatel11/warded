"""WP-4 acceptance: grants, row rules, masks and the single enforcement point.

Uses the demo catalog fixture (``support.demo_catalog``, identical to the catalog WP-1
builds from the demo databases); ``govern`` runs WP-2's real ``qualify_columns`` and
``column_lineage``.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

from support.demo_catalog import FakeCatalog
from warded.config import LoadedConfig
from warded.config.models import Grant, RowRuleSpec
from warded.context import CallContext
from warded.contracts import ExplainGrantsRequest
from warded.errors import ErrorCode, WardedError
from warded.ir import BoundQuery, verify_seal
from warded.policy import PolicyEngineImpl
from warded.policy.grants import decide
from warded.policy.rules import compile_rule
from warded.sql import bind_sql, guard_sql
from warded.types import Address, NamespacePath, Privilege

Ctx = Callable[..., CallContext]


def _engine(cfg: LoadedConfig) -> PolicyEngineImpl:
    return PolicyEngineImpl(cfg, FakeCatalog(), registry=None)  # type: ignore[arg-type]


def _bound(engine: PolicyEngineImpl, ctx: CallContext, sql: str, source: str) -> BoundQuery:
    dialect = "sqlite" if source == "shop" else "duckdb"
    return bind_sql(
        guard_sql(sql, dialect=dialect, max_rows=1000),
        dialect=dialect,
        catalog=FakeCatalog(),
        pinned_source=source,
        visible=lambda p: engine.can(ctx, p, Privilege.DISCOVER),
        source_gate=lambda s: engine.can_query_source(ctx, s),
        input_sql=sql,
    )


def test_most_specific_grant_wins() -> None:
    grants = [
        Grant(path="shop", privileges=[Privilege.DISCOVER, Privilege.QUERY]),
        Grant(path="shop.default.main.secrets", privileges=[Privilege.DISCOVER]),
        Grant(path="shop.default.main.hidden", privileges=[]),
    ]
    assert decide(grants, NamespacePath.parse("shop.default.main.orders"), Privilege.QUERY)
    assert not decide(grants, NamespacePath.parse("shop.default.main.secrets"), Privilege.QUERY)
    assert decide(grants, NamespacePath.parse("shop.default.main.secrets"), Privilege.DISCOVER)
    assert not decide(grants, NamespacePath.parse("shop.default.main.hidden"), Privilege.DISCOVER)
    assert not decide(grants, NamespacePath.parse("marketing"), Privilege.DISCOVER)


def test_missing_attribute_fails_closed(make_ctx: Ctx) -> None:
    ctx = make_ctx("ana")  # ana has no 'region' attribute
    rule = RowRuleSpec.model_validate(
        {"attribute_equals": {"column": "region", "attribute": "region"}}
    )
    with pytest.raises(WardedError) as exc:
        compile_rule(
            rule,
            principal=ctx.principal,
            relation=Address.parse("shop.default.main.customers"),
            parent_scan=lambda a: None,
        )  # type: ignore[arg-type,return-value]
    assert exc.value.code is ErrorCode.ATTRIBUTE_MISSING


def test_star_drops_denied_column_and_explicit_reference_is_denied(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine, ctx = _engine(demo_config), make_ctx("ana")
    governed = engine.govern(ctx, _bound(engine, ctx, "SELECT * FROM products", "shop"))
    assert "unit_cost" not in [c.name for c in governed.output]
    with pytest.raises(WardedError) as exc:
        engine.govern(ctx, _bound(engine, ctx, "SELECT sum(unit_cost) FROM products", "shop"))
    assert exc.value.code is ErrorCode.COLUMN_DENIED


def test_mask_applies_at_the_scan(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, ctx = _engine(demo_config), make_ctx("ana")
    governed = engine.govern(
        ctx, _bound(engine, ctx, "SELECT id FROM customers WHERE email LIKE 'a%'", "shop")
    )
    (scan,) = governed.scans.values()
    assert "email" in scan.policy.masks
    assert "'***'" in scan.select.sql()  # the WHERE above sees '***', never the raw value
    verify_seal(governed)


def test_row_rule_propagates_via_parent(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, ctx = _engine(demo_config), make_ctx("mo")
    governed = engine.govern(
        ctx, _bound(engine, ctx, "SELECT sum(spend_usd) FROM ad_spend_daily", "marketing")
    )
    (scan,) = governed.scans.values()
    sql = scan.select.sql(dialect="duckdb")
    assert "campaign_id IN (SELECT" in sql and "'EMEA'" in sql
    assert scan.policy.filtered


def test_raw_sql_on_ungranted_source_is_refused(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine, ctx = _engine(demo_config), make_ctx("mo")
    assert not engine.can_query_source(ctx, "shop")
    with pytest.raises(WardedError) as exc:
        _bound(engine, ctx, "SELECT count(*) FROM orders", "shop")
    assert exc.value.family.value == "RELATION_DENIED"


def test_explain_grants_is_person_centred(demo_config: LoadedConfig, make_ctx: Ctx) -> None:
    engine = _engine(demo_config)
    ana = engine.explain_grants(
        make_ctx("ana"), ExplainGrantsRequest(object="shop.default.main.customers")
    )
    assert ana.verdict == "allowed"
    assert {c.name: c.access for c in ana.columns}["email"] == "masked"
    mo = engine.explain_grants(
        make_ctx("mo"), ExplainGrantsRequest(object="marketing.default.main.campaigns")
    )
    assert mo.verdict == "allowed_filtered"
    assert mo.roles_that_allow == []  # mo has neither audit nor explain_any


def test_explaining_someone_else_needs_explain_any(
    demo_config: LoadedConfig, make_ctx: Ctx
) -> None:
    engine = _engine(demo_config)
    with pytest.raises(WardedError) as exc:
        engine.explain_grants(make_ctx("ana"), ExplainGrantsRequest(principal="mo"))
    assert exc.value.code.value == "PRIVILEGE_DENIED"
    assert (
        engine.explain_grants(make_ctx("ada"), ExplainGrantsRequest(principal="mo")).subject == "mo"
    )


def test_lint_passes_on_demo(demo_config: LoadedConfig) -> None:
    assert not [f for f in _engine(demo_config).lint() if f.severity == "error"]
