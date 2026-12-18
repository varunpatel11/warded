"""WP-3: registry validation and compiler rules beyond the acceptance tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from support.demo_catalog import FakeCatalog
from warded.config import LoadedConfig, LoadedModel
from warded.config.models import SemanticModelFile
from warded.contracts import SemanticQuerySpec
from warded.errors import ErrorCode, WardedError
from warded.interfaces import SemanticRegistry
from warded.ir import BoundQuery, iter_scan_refs
from warded.semantic import SemanticCompilerImpl, build_registry
from warded.types import Address, NamespacePath, RelationKind

CATALOG = FakeCatalog()


def _physical(a: Address):  # type: ignore[no-untyped-def]
    return next((r for r in CATALOG.relations() if r.address == a), None)


def _everything(_: NamespacePath) -> bool:
    return True


def _registry_from(*docs: dict[str, Any]) -> SemanticRegistry:
    models = [
        LoadedModel(Path(f"{d['name']}.yaml"), SemanticModelFile.model_validate(d)) for d in docs
    ]
    return build_registry(models, physical=_physical)


def _compile(reg: SemanticRegistry, **spec: Any) -> BoundQuery:
    return SemanticCompilerImpl(reg, CATALOG).compile(
        SemanticQuerySpec.model_validate(spec), visible=_everything
    )


SHOP_MODEL: dict[str, Any] = {
    "name": "shop_model",
    "datasets": [
        {
            "name": "customers",
            "source": "shop.default.main.customers",
            "fields": [{"name": "id"}, {"name": "region"}],
            "measures": [{"name": "n", "expression": "COUNT(*)"}],
        },
        {
            "name": "orders",
            "source": "shop.default.main.orders",
            "fields": [
                {"name": "id"},
                {"name": "customer_id"},
                {"name": "status"},
                {
                    "name": "order_date",
                    "datatype": "Date",
                    "dimension": {"is_time": True, "time_grains": ["month"]},
                },
            ],
            "measures": [{"name": "orders_n", "expression": "COUNT(*)"}],
        },
        {
            "name": "products",
            "source": "shop.default.main.products",
            "measures": [{"name": "skus", "expression": "COUNT(DISTINCT sku)"}],
        },
        {
            "name": "order_items",
            "source": "shop.default.main.order_items",
            "fields": [{"name": "order_id"}, {"name": "quantity"}, {"name": "product_id"}],
            "measures": [{"name": "units", "expression": "SUM(quantity)"}],
        },
    ],
    "relationships": [
        {
            "name": "order_customer",
            "from": "orders",
            "to": "customers",
            "from_columns": ["customer_id"],
            "to_columns": ["id"],
        },
        {
            "name": "item_order",
            "from": "order_items",
            "to": "orders",
            "from_columns": ["order_id"],
            "to_columns": ["id"],
        },
        {
            "name": "item_order_again",
            "from": "order_items",
            "to": "orders",
            "from_columns": ["product_id"],
            "to_columns": ["id"],
        },
    ],
    "metrics": [
        {"name": "customer_count", "measure": "customers.n"},
        {"name": "order_total", "measure": "orders.orders_n"},
        {
            "name": "completed_orders",
            "measure": "orders.orders_n",
            "filter": "orders.status = 'completed'",
        },
        {"name": "units", "measure": "order_items.units"},
        {"name": "sku_count", "measure": "products.skus"},
        {"name": "units_per_order", "numerator": "units", "denominator": "order_total"},
    ],
}


@pytest.fixture(scope="module")
def shop_reg() -> SemanticRegistry:
    return _registry_from(SHOP_MODEL)


@pytest.mark.parametrize(
    ("spec", "code"),
    [
        ({"metrics": ["customer_count"], "dimensions": ["orders.status"]}, ErrorCode.FANOUT_RISK),
        ({"metrics": ["sku_count"], "dimensions": ["orders.status"]}, ErrorCode.NO_JOIN_PATH),
        ({"metrics": ["units"], "dimensions": ["orders.status"]}, ErrorCode.AMBIGUOUS_JOIN_PATH),
        (
            {"metrics": ["order_total"], "dimensions": ["orders.order_date"], "time_grain": "week"},
            ErrorCode.INVALID_GRAIN,
        ),
        (
            {"metrics": ["order_total"], "order_by": [{"field": "orders.status"}]},
            ErrorCode.INVALID_SEMANTIC_QUERY,
        ),
        ({"metrics": []}, ErrorCode.INVALID_SEMANTIC_QUERY),
        ({"metrics": ["order_total", "order_total"]}, ErrorCode.INVALID_SEMANTIC_QUERY),
        ({"metrics": ["order_total"], "dimensions": ["id"]}, ErrorCode.AMBIGUOUS_NAME),
    ],
)
def test_compile_rule_errors(
    shop_reg: SemanticRegistry, spec: dict[str, Any], code: ErrorCode
) -> None:
    with pytest.raises(WardedError) as exc:
        _compile(shop_reg, **spec)
    assert exc.value.code is code


def test_different_metric_filters_gate_each_aggregate(shop_reg: SemanticRegistry) -> None:
    bound = _compile(shop_reg, metrics=["order_total", "completed_orders"])
    sql = bound.ast.sql(dialect="duckdb")
    assert "CASE WHEN" in sql and "WHERE" not in sql
    assert bound.output_names == ("order_total", "completed_orders")


def test_unqualified_dimension_and_requested_objects(shop_reg: SemanticRegistry) -> None:
    bound = _compile(shop_reg, metrics=["customer_count"], dimensions=["region"])
    assert bound.output_names == ("customers.region", "customer_count")
    by_kind = {r.kind: r for r in bound.requested}
    assert by_kind[RelationKind.METRIC].address == Address.parse(
        "semantic.default.shop_model.customer_count"
    )
    assert by_kind[RelationKind.MODEL].columns == frozenset({"region"})
    assert bound.has_order_by and bound.dialect == "duckdb"


def test_visibility_hides_metrics_and_dimensions(demo_config: LoadedConfig) -> None:
    reg = build_registry(demo_config.models, physical=_physical)
    compiler = SemanticCompilerImpl(reg, CATALOG)
    no_growth = lambda p: "growth" not in p.parts  # noqa: E731
    with pytest.raises(WardedError) as exc:
        compiler.compile(SemanticQuerySpec(metrics=["spend"]), visible=no_growth)
    assert exc.value.code is ErrorCode.UNKNOWN_METRIC
    no_customers = lambda p: p.parts[-1:] != ("customers",)  # noqa: E731
    with pytest.raises(WardedError) as exc:
        compiler.compile(
            SemanticQuerySpec(metrics=["revenue"], dimensions=["customers.region"]),
            visible=no_customers,
        )
    assert exc.value.code is ErrorCode.UNKNOWN_DIMENSION
    with pytest.raises(WardedError) as exc:  # hidden field: never a dimension
        compiler.compile(
            SemanticQuerySpec(metrics=["revenue"], dimensions=["products.unit_cost"]),
            visible=_everything,
        )
    assert exc.value.code is ErrorCode.UNKNOWN_DIMENSION


def test_ambiguous_metric_name_needs_qualifying(demo_config: LoadedConfig) -> None:
    other = demo_config.models[0].model.model_copy(update={"name": "commerce_copy"})
    models = [*demo_config.models, LoadedModel(Path("copy.yaml"), other)]
    reg = build_registry(models, physical=_physical)
    compiler = SemanticCompilerImpl(reg, CATALOG)
    with pytest.raises(WardedError) as exc:
        compiler.compile(SemanticQuerySpec(metrics=["revenue"]), visible=_everything)
    assert exc.value.code is ErrorCode.AMBIGUOUS_NAME
    bound = compiler.compile(
        SemanticQuerySpec(metrics=["commerce_copy.revenue"]), visible=_everything
    )
    assert bound.semantic is not None
    assert bound.semantic.model == NamespacePath(("semantic", "default", "commerce_copy"))


def test_multi_leg_query_uses_ctes_and_null_safe_join(demo_config: LoadedConfig) -> None:
    reg = build_registry(demo_config.models, physical=_physical)
    bound = SemanticCompilerImpl(reg, CATALOG).compile(
        SemanticQuerySpec(metrics=["roas"], dimensions=["campaigns.channel"], limit=3),
        visible=_everything,
    )
    sql = bound.ast.sql(dialect="duckdb")
    assert "FULL OUTER JOIN" in sql and "IS NOT DISTINCT FROM" in sql and "NULLIF" in sql
    assert bound.user_limit == 3
    assert len(list(iter_scan_refs(bound.ast))) == len(bound.scans) == 6
    assert {s.leg_id for s in bound.scans.values()} == {"l1", "l2"}
    assert all(not s.written_name for s in bound.scans.values())


def test_registry_views(demo_config: LoadedConfig) -> None:
    reg = build_registry(demo_config.models, physical=_physical)
    aov = reg.metric(Address.parse("semantic.default.commerce.aov"))
    assert aov.type == "ratio" and aov.inputs == ("revenue", "order_count")
    assert aov.time_dimension == "orders.order_date"
    assert "average order value" in aov.synonyms
    items = reg.dataset(Address.parse("semantic.default.commerce.order_items"))
    assert {m.name: m.additive for m in items.measures} == {
        "line_revenue": True,
        "line_cost": True,
        "distinct_orders": False,
    }
    roas = reg.metric(Address.parse("semantic.default.growth.roas"))
    assert len(roas.datasets) == 2
    assert reg.dimensions_for(roas.address)[0].startswith("campaigns.")
    with pytest.raises(WardedError) as exc:
        reg.metric(Address.parse("semantic.default.commerce.nope"))
    assert exc.value.code is ErrorCode.UNKNOWN_METRIC
    with pytest.raises(WardedError) as exc:
        reg.dataset(Address.parse("semantic.default.commerce.nope"))
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION
    assert {m.name for m in reg.models()} == {"commerce", "growth"}
    assert reg.version.startswith("sha256:")


def _broken(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "name": "broken",
        "datasets": [
            {
                "name": "orders",
                "source": "shop.default.main.orders",
                "fields": [{"name": "id"}, {"name": "status"}],
                "measures": [{"name": "n", "expression": "COUNT(*)"}],
            }
        ],
        "metrics": [{"name": "order_n", "measure": "orders.n"}],
    }
    base.update(changes)
    return base


@pytest.mark.parametrize(
    ("doc", "loc"),
    [
        (
            _broken(datasets=[{"name": "x", "source": "shop.default.main.nope"}], metrics=[]),
            "datasets.0.source",
        ),
        (
            _broken(
                datasets=[
                    {"name": "x", "source": "shop.default.main.orders", "fields": [{"name": "no"}]}
                ],
                metrics=[],
            ),
            "datasets.0.fields.0",
        ),
        (
            _broken(
                datasets=[
                    {
                        "name": "x",
                        "source": "shop.default.main.orders",
                        "measures": [{"name": "m", "expression": "id + 1"}],
                    }
                ],
                metrics=[],
            ),
            "datasets.0.measures.0.expression",
        ),
        (
            _broken(metrics=[{"name": "a", "expression": "b"}, {"name": "b", "expression": "a"}]),
            "metrics.0",
        ),
        (
            _broken(metrics=[{"name": "m", "measure": "orders.n", "filter": "other.x = 1"}]),
            "metrics.0.filter",
        ),
        (_broken(metrics=[{"name": "m", "measure": "orders.missing"}]), "metrics.0.measure"),
    ],
)
def test_registry_validation_names_file_and_key(doc: dict[str, Any], loc: str) -> None:
    doc["name"] = "broken_model"
    with pytest.raises(WardedError) as exc:
        _registry_from(doc)
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    errors = exc.value.details["errors"]
    assert isinstance(errors, list) and errors
    first = errors[0]
    assert isinstance(first, dict)
    assert first["file"] == "broken_model.yaml" and first["loc"] == loc
