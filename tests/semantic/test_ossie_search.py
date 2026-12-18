"""WP-3: Ossie interchange details and BM25 glossary search."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from support.demo_catalog import FakeCatalog
from warded.config import LoadedConfig, LoadedModel
from warded.errors import ErrorCode, WardedError
from warded.search import BM25Index, build_index
from warded.search.bm25 import tokenize
from warded.semantic import build_registry
from warded.semantic.ossie import OSSIE_VERSION, export_ossie, import_ossie
from warded.types import Address, NamespacePath, RelationKind

CATALOG = FakeCatalog()


def _physical(a: Address):  # type: ignore[no-untyped-def]
    return next((r for r in CATALOG.relations() if r.address == a), None)


def _everything(_: NamespacePath) -> bool:
    return True


def _commerce(cfg: LoadedConfig) -> Any:
    return next(lm.model for lm in cfg.models if lm.model.name == "commerce")


def test_export_is_portable_ossie(demo_config: LoadedConfig) -> None:
    doc = export_ossie(_commerce(demo_config))
    assert doc["version"] == OSSIE_VERSION
    assert set(doc) <= {
        "version", "name", "description", "ai_context", "datasets", "relationships",
        "metrics", "nonportable_extensions",
    }  # fmt: skip
    orders = next(d for d in doc["datasets"] if d["name"] == "orders")
    assert orders["source"] == {
        "kind": "table",
        "identifier": ["shop", "default", "main", "orders"],
    }
    assert all("expression" in f for d in doc["datasets"] for f in d.get("fields", []))
    assert "default_time_dimension" not in orders and "measures" not in orders
    items = next(d for d in doc["datasets"] if d["name"] == "order_items")
    assert {m["name"] for m in items["metrics"]} == {"line_revenue", "line_cost", "distinct_orders"}
    metrics = {m["name"]: m["expression"]["sql"] for m in doc["metrics"]}
    assert metrics["revenue"].startswith("SUM(CASE WHEN orders.status")
    assert "order_items.line_revenue" in metrics["revenue"]
    assert metrics["aov"] == "CAST(revenue AS DOUBLE) / NULLIF(order_count, 0)"
    assert metrics["gross_margin"] == "revenue - cost_of_goods"
    assert all(set(m) <= {"name", "expression", "display_name", "description", "datatype",
                          "ai_context", "extended_metadata", "nonportable_extensions"}
               for m in doc["metrics"])  # fmt: skip


def test_import_plain_ossie_document() -> None:
    doc: dict[str, Any] = {
        "version": "0.3.0",
        "name": "sales",
        "datasets": [
            {
                "name": "orders",
                "source": {"kind": "table", "identifier": ["shop", "default", "main", "orders"]},
                "primary_key": ["id"],
                "fields": [
                    {"name": "id", "expression": {"sql": "id"}},
                    {"name": "status", "expression": "status"},
                ],
                "metrics": [{"name": "n", "expression": {"sql": "COUNT(*)"}}],
            }
        ],
        "metrics": [
            {"name": "order_count", "expression": {"sql": "SUM(orders.n)"}},
            {"name": "max_id", "expression": {"sql": "MAX(orders.id)"}},
            {"name": "double_count", "expression": {"sql": "order_count * 2"}},
        ],
        "nonportable_extensions": [{"vendor_name": "acme", "data": {"x": 1}}],
    }
    model = import_ossie(doc)
    by_name = {m.name: m for m in model.metrics}
    assert by_name["order_count"].measure == "orders.n"
    assert by_name["max_id"].measure == "orders.max_id_measure"
    assert by_name["double_count"].resolved_type == "derived"
    assert model.nonportable_extensions[0].vendor_name == "acme"
    assert model.domain == "default"
    reg = build_registry([LoadedModel(Path("sales.json"), model)], physical=_physical)
    assert any(r.kind is RelationKind.METRIC for r in reg.relations())


@pytest.mark.parametrize(
    "doc",
    [
        {"version": "0.2", "name": "x", "datasets": []},
        {"version": "0.3.0", "semantic_model": []},
        {
            "version": "0.3.0",
            "name": "x",
            "datasets": [{"name": "a", "source": {"kind": "query", "identifier": ["q"]}}],
        },
        {
            "version": "0.3.0",
            "name": "x",
            "datasets": [{"name": "a", "source": "shop.default.main.orders"}],
            "metrics": [{"name": "m", "expression": {"sql": "SUM(a.x) / COUNT(a.y) + 1"}}],
        },
        {"version": "0.3.0", "name": "x", "datasets": []},
    ],
)
def test_import_rejects_what_it_cannot_represent(doc: dict[str, Any]) -> None:
    with pytest.raises(WardedError) as exc:
        import_ossie(doc)
    assert exc.value.code is ErrorCode.CONFIG_INVALID


def test_tokenizer() -> None:
    assert tokenize("Orders.order_date, Glass") == ["order", "order", "date", "glass"]


def test_search_kinds_fields_and_ties(demo_config: LoadedConfig) -> None:
    reg = build_registry(demo_config.models, physical=_physical)
    index = build_index(CATALOG, reg)
    fields = index.search("territory", visible=_everything, kinds=frozenset({"field"}), limit=3)
    assert fields[0].name == "semantic.default.commerce.customers.region"
    assert fields[0].kind == "field" and not fields[0].queryable
    tables = index.search(
        "campaigns", visible=_everything, kinds=frozenset({RelationKind.TABLE}), limit=5
    )
    assert tables[0].name == "marketing.default.main.campaigns"
    assert all(h.kind is RelationKind.TABLE for h in tables)
    roas = index.search("return on ad spend", visible=_everything, kinds=None, limit=1)
    assert roas[0].name == "semantic.default.growth.roas"
    hidden = index.search("unit cost", visible=_everything, kinds=frozenset({"field"}), limit=10)
    assert all("unit_cost" not in h.name for h in hidden)
    assert index.search("!!!", visible=_everything, kinds=None, limit=5) == []
    tie = BM25Index([("b", RelationKind.TABLE, "x"), ("a", RelationKind.TABLE, "x")])
    assert [h.name for h in tie.search("x", visible=_everything, kinds=None, limit=5)] == ["a", "b"]
