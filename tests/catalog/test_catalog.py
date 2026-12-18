"""WP-1 acceptance: namespace catalog building and resolution."""

from __future__ import annotations

import pytest

from support.demo_catalog import demo_relations, demo_sources
from warded.catalog.namespace import NamespaceCatalog
from warded.errors import ErrorCode, WardedError
from warded.types import Address, NamespacePath, NodeType, RelationKind

pytestmark = pytest.mark.pending("WP-1")


def _catalog() -> NamespaceCatalog:
    return NamespaceCatalog(demo_sources(), demo_relations(), version="v1")


def everything(_: NamespacePath) -> bool:
    return True


def test_children_walk_the_tree() -> None:
    cat = _catalog()
    assert [c.name for c in cat.children(NamespacePath())] == ["marketing", "shop"]
    assert [c.name for c in cat.children(NamespacePath.parse("shop"))] == ["default"]
    rels = cat.children(NamespacePath.parse("shop.default.main"))
    assert {c.name for c in rels} == {"customers", "products", "orders", "order_items"}
    assert all(c.node_type is NodeType.RELATION and c.kind is RelationKind.TABLE for c in rels)


def test_resolve_short_and_full_names() -> None:
    cat = _catalog()
    want = Address("shop", "default", "main", "orders")
    assert cat.resolve("orders", visible=everything).address == want
    assert cat.resolve("shop.default.main.orders", visible=everything).address == want
    assert cat.resolve("ORDERS", visible=everything).address == want  # case-insensitive fallback


def test_resolve_hides_invisible_names() -> None:
    cat = _catalog()

    def shop_only(p: NamespacePath) -> bool:
        return p.parts[:1] in ((), ("shop",))

    with pytest.raises(WardedError) as exc:
        cat.resolve("campaigns", visible=shop_only)
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION
    assert not any("marketing" in c for c in exc.value.candidates)


@pytest.mark.parametrize(
    ("source", "parts", "dialect", "table"),
    [
        ("marketing", ["marketing", "main", "campaigns"], "duckdb", "campaigns"),
        ("marketing", ["main", "Campaigns"], "duckdb", "campaigns"),
        ("shop", ["CUSTOMERS"], "sqlite", "customers"),
    ],
)
def test_resolve_native(source: str, parts: list[str], dialect: str, table: str) -> None:
    rel = _catalog().resolve_native(source, parts, dialect=dialect)
    assert rel is not None and rel.address.relation == table


@pytest.mark.parametrize("parts", [["sqlite_master"], ["customеrs"], ["__warded_s1"]])
def test_unknown_native_names(parts: list[str]) -> None:
    # system tables are never catalogued; the homoglyph (Cyrillic e) is a different name
    assert _catalog().resolve_native("shop", parts, dialect="sqlite") is None
