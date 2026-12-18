"""WP-1 tests: namespace resolution edge cases beyond the acceptance set."""

from __future__ import annotations

import pytest

from support.demo_catalog import demo_relations, demo_sources
from warded.catalog.namespace import NamespaceCatalog
from warded.errors import ErrorCode, WardedError
from warded.types import (
    Address,
    NamespacePath,
    NodeType,
    Relation,
    RelationKind,
    SourceInfo,
    SourceType,
)


def everything(_: NamespacePath) -> bool:
    return True


def _catalog(extra: list[Relation] | None = None) -> NamespaceCatalog:
    sources = dict(demo_sources())
    sources["semantic"] = SourceInfo("semantic", None, "duckdb")
    sources["pg"] = SourceInfo("pg", SourceType.POSTGRES, "postgres", default_schema="public")
    sources["snow"] = SourceInfo(
        "snow", SourceType.SNOWFLAKE, "snowflake", native_catalogs=("ANALYTICS",),
        default_schema="PUBLIC",
    )  # fmt: skip
    rels = [
        *demo_relations(),
        Relation(Address("semantic", "default", "commerce", "orders"), RelationKind.MODEL),
        Relation(Address("semantic", "default", "commerce", "revenue"), RelationKind.METRIC),
        Relation(Address("shop", "default", "main", "odd.name"), RelationKind.TABLE),
        Relation(Address("pg", "default", "public", "Orders"), RelationKind.TABLE),
        Relation(Address("pg", "default", "public", "orders"), RelationKind.TABLE),
        Relation(Address("pg", "default", "sales", "leads"), RelationKind.TABLE),
        Relation(Address("snow", "ANALYTICS", "PUBLIC", "ORDERS"), RelationKind.TABLE),
        *(extra or []),
    ]
    return NamespaceCatalog(sources, rels, version="v1")


def test_ambiguous_short_name_lists_only_visible_candidates() -> None:
    cat = _catalog()
    with pytest.raises(WardedError) as exc:
        cat.resolve("orders", visible=everything)
    assert exc.value.code is ErrorCode.AMBIGUOUS_NAME
    assert exc.value.candidates == sorted(exc.value.candidates)
    assert "semantic.default.commerce.orders" in exc.value.candidates

    def no_semantic(p: NamespacePath) -> bool:
        return p.parts[:1] not in (("semantic",), ("pg",), ("snow",))

    rel = cat.resolve("orders", visible=no_semantic)
    assert rel.address == Address("shop", "default", "main", "orders")


def test_exact_match_beats_case_insensitive_match() -> None:
    cat = _catalog()
    assert cat.resolve("pg.default.public.Orders", visible=everything).address.relation == "Orders"
    assert cat.resolve("public.orders", visible=everything).address.relation == "orders"
    with pytest.raises(WardedError) as exc:
        cat.resolve("public.ORDERS", visible=everything)  # two case-insensitive matches
    assert exc.value.code is ErrorCode.AMBIGUOUS_NAME


def test_kinds_and_source_filters() -> None:
    cat = _catalog()
    metric = cat.resolve("revenue", visible=everything, kinds=frozenset({RelationKind.METRIC}))
    assert metric.kind is RelationKind.METRIC
    model = cat.resolve(
        "commerce.orders", visible=everything, kinds=frozenset({RelationKind.MODEL})
    )
    assert model.address.source == "semantic"
    assert cat.resolve("orders", visible=everything, source="shop").address.source == "shop"


def test_quoted_parts_and_malformed_names() -> None:
    cat = _catalog()
    assert cat.resolve('"odd.name"', visible=everything).address.relation == "odd.name"
    assert cat.resolve('shop.default.main."odd.name"', visible=everything)
    for bad in ["", "a..b", '"unterminated', "a.b.c.d.e", "__warded_s1", "main.__WARDED_x"]:
        with pytest.raises(WardedError) as exc:
            cat.resolve(bad, visible=everything)
        assert exc.value.code is ErrorCode.UNKNOWN_RELATION
        assert exc.value.candidates == []


def test_unknown_names_suggest_close_visible_names_only() -> None:
    cat = _catalog()
    with pytest.raises(WardedError) as exc:
        cat.resolve("custmers", visible=everything)
    assert exc.value.candidates == ["shop.default.main.customers"]

    def no_shop(p: NamespacePath) -> bool:
        return p.parts[:1] != ("shop",)

    with pytest.raises(WardedError) as exc:
        cat.resolve("custmers", visible=no_shop)
    assert exc.value.candidates == []


def test_homoglyph_and_system_tables_never_resolve() -> None:
    cat = _catalog()
    for name in ["custоmers", "sqlite_master", "information_schema.tables", "duckdb_tables"]:
        with pytest.raises(WardedError) as exc:
            cat.resolve(name, visible=everything)
        assert exc.value.code is ErrorCode.UNKNOWN_RELATION


@pytest.mark.parametrize(
    ("source", "parts", "dialect", "want"),
    [
        ("pg", ["Orders"], "postgres", "Orders"),  # exact (quoted identifier)
        ("pg", ["orders"], "postgres", "orders"),
        ("pg", ["ORDERS"], "postgres", "orders"),  # unquoted folds to lower case
        ("pg", ["sales", "leads"], "postgres", "leads"),
        ("pg", ["leads"], "postgres", None),  # not in the default schema
        ("snow", ["orders"], "snowflake", "ORDERS"),  # unquoted folds to upper case
        ("snow", ["analytics", "public", "orders"], "snowflake", "ORDERS"),
        ("snow", ["OTHER", "PUBLIC", "ORDERS"], "snowflake", None),
        ("marketing", ["other", "main", "campaigns"], "duckdb", None),
        ("shop", ["Customers"], "mysql", None),  # case-sensitive dialect
        ("shop", ["Customers"], "bigquery", None),  # case-sensitive table names
        ("shop", ["customers"], "no-such-dialect", "customers"),
        ("shop", ["Customers"], "no-such-dialect", None),
        ("shop", ["a", "b", "c", "d"], "sqlite", None),
        ("semantic", ["revenue"], "duckdb", None),  # semantic objects are not backend tables
        ("nowhere", ["t"], "sqlite", None),
    ],
)
def test_resolve_native_dialect_rules(
    source: str, parts: list[str], dialect: str, want: str | None
) -> None:
    rel = _catalog().resolve_native(source, parts, dialect=dialect)
    assert (rel.address.relation if rel else None) == want


def test_tree_nodes_and_errors() -> None:
    cat = _catalog()
    root = cat.children(NamespacePath())
    assert [c.name for c in root] == ["marketing", "pg", "semantic", "shop", "snow"]
    assert all(c.node_type is NodeType.SOURCE for c in root)
    catalogs = cat.children(NamespacePath.parse("snow"))
    assert [(c.name, c.node_type) for c in catalogs] == [("ANALYTICS", NodeType.CATALOG)]
    schemas = cat.children(NamespacePath.parse("pg.default"))
    assert [(c.name, c.node_type) for c in schemas] == [
        ("public", NodeType.SCHEMA),
        ("sales", NodeType.SCHEMA),
    ]
    assert cat.children(NamespacePath.parse("shop.default.main.orders")) == []
    with pytest.raises(WardedError) as exc:
        cat.children(NamespacePath.parse("nope"))
    assert exc.value.code is ErrorCode.UNKNOWN_SOURCE
    with pytest.raises(WardedError) as exc:
        cat.children(NamespacePath.parse("shop.other"))
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION
    with pytest.raises(WardedError) as exc:
        cat.children(NamespacePath.parse("shop.default.main.nope"))
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION


def test_lookup_helpers() -> None:
    cat = _catalog()
    assert cat.version == "v1"
    assert cat.source("shop").dialect == "sqlite"
    with pytest.raises(WardedError) as exc:
        cat.source("nope")
    assert exc.value.code is ErrorCode.UNKNOWN_SOURCE
    with pytest.raises(WardedError) as exc:
        cat.get(Address("shop", "default", "main", "nope"))
    assert exc.value.code is ErrorCode.UNKNOWN_RELATION
    shop = list(cat.relations(source="shop"))
    assert shop and all(r.address.source == "shop" for r in shop)
    assert len(list(cat.relations())) == len(demo_relations()) + 7
