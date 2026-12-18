"""WP-3 acceptance: registry validation, compilation, Ossie interchange, glossary search."""

from __future__ import annotations

import pytest

from support.demo_catalog import FakeCatalog
from warded.config import LoadedConfig
from warded.config.models import SemanticModelFile
from warded.contracts import Filter, OrderBy, SemanticQuerySpec
from warded.errors import ErrorCode, WardedError
from warded.interfaces import SemanticRegistry
from warded.ir import iter_scan_refs
from warded.search import build_index
from warded.semantic import SemanticCompilerImpl, build_registry
from warded.semantic.ossie import OSSIE_VERSION, export_ossie, import_ossie
from warded.types import Address, FilterOp, NamespacePath, RelationKind, TimeGrain


def everything(_: NamespacePath) -> bool:
    return True


def _registry(cfg: LoadedConfig) -> SemanticRegistry:
    catalog = FakeCatalog()
    return build_registry(
        cfg.models,
        physical=lambda a: next((r for r in catalog.relations() if r.address == a), None),
    )


def _compile(cfg: LoadedConfig, spec: SemanticQuerySpec):  # type: ignore[no-untyped-def]
    return SemanticCompilerImpl(_registry(cfg), FakeCatalog()).compile(spec, visible=everything)


def test_registry_exposes_models_and_metrics(demo_config: LoadedConfig) -> None:
    reg = _registry(demo_config)
    by_addr = {r.address: r for r in reg.relations()}
    assert by_addr[Address.parse("semantic.default.commerce.revenue")].kind is RelationKind.METRIC
    customers = by_addr[Address.parse("semantic.default.commerce.customers")]
    assert customers.kind is RelationKind.MODEL
    dims = reg.dimensions_for(Address.parse("semantic.default.commerce.revenue"))
    assert "customers.region" in dims and "orders.order_date" in dims
    assert "products.unit_cost" not in dims  # hidden field


def test_simple_query_has_one_leg_and_scans_physical_tables(demo_config: LoadedConfig) -> None:
    bound = _compile(
        demo_config,
        SemanticQuerySpec(
            metrics=["revenue", "order_count"],
            dimensions=["orders.order_date"],
            time_grain=TimeGrain.MONTH,
            filters=[
                Filter(
                    field="orders.order_date",
                    op=FilterOp.BETWEEN,
                    value=["2025-01-01", "2025-12-31"],
                )
            ],
            order_by=[OrderBy(field="orders.order_date")],
        ),
    )
    assert bound.semantic is not None and len(bound.semantic.legs) == 1
    assert {s.address.relation for s in bound.scans.values()} == {"order_items", "orders"}
    assert len(list(iter_scan_refs(bound.ast))) == len(bound.scans)
    assert bound.output_names == ("orders.order_date__month", "revenue", "order_count")


def test_cross_source_ratio_compiles_to_two_legs(demo_config: LoadedConfig) -> None:
    bound = _compile(
        demo_config, SemanticQuerySpec(metrics=["roas"], dimensions=["campaigns.channel"])
    )
    assert bound.semantic is not None and len(bound.semantic.legs) == 2
    assert bound.sources == {"shop", "marketing"}


@pytest.mark.parametrize(
    ("spec", "code"),
    [
        (SemanticQuerySpec(metrics=["nope"]), ErrorCode.UNKNOWN_METRIC),
        (
            SemanticQuerySpec(metrics=["revenue"], dimensions=["customers.nope"]),
            ErrorCode.UNKNOWN_DIMENSION,
        ),
        (
            SemanticQuerySpec(metrics=["revenue"], time_grain=TimeGrain.MONTH),
            ErrorCode.INVALID_GRAIN,
        ),
        (
            SemanticQuerySpec(metrics=["spend"], dimensions=["customers.region"]),
            ErrorCode.UNKNOWN_DIMENSION,
        ),
    ],
)
def test_compile_errors(
    demo_config: LoadedConfig, spec: SemanticQuerySpec, code: ErrorCode
) -> None:
    with pytest.raises(WardedError) as exc:
        _compile(demo_config, spec)
    assert exc.value.code is code


@pytest.mark.pending("WP-3")
def test_ossie_round_trip(demo_config: LoadedConfig) -> None:
    for loaded in demo_config.models:
        doc = export_ossie(loaded.model)
        assert doc["version"] == OSSIE_VERSION
        assert any(e["vendor_name"] == "warded" for e in doc.get("nonportable_extensions", []))
        assert import_ossie(doc) == loaded.model
        assert isinstance(import_ossie(doc), SemanticModelFile)


@pytest.mark.pending("WP-3")
def test_glossary_search_ranks_synonyms(demo_config: LoadedConfig) -> None:
    index = build_index(FakeCatalog(), _registry(demo_config))
    hits = index.search("average order value", visible=everything, kinds=None, limit=5)
    assert hits[0].name == "semantic.default.commerce.aov"
    hidden = index.search("average order value", visible=lambda p: False, kinds=None, limit=5)
    assert hidden == []
