"""Test doubles for the demo namespace, for unit tests that should not introspect the
demo databases.

``demo_relations()`` mirrors what introspection produces for the demo databases
(columns, logical types, backend names, tags, row security); the catalog tests compare
the two. If the generator's schema changes, update it here once.

``FakeCatalog`` implements the ``Catalog`` protocol with *simplified* resolution (exact
address, or a unique case-insensitive suffix). It is a stand-in, not the spec: the real
rules live in ``warded.catalog.namespace``.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence

from warded.errors import ErrorCode, WardedError
from warded.interfaces import NamespaceChild, Visibility
from warded.types import (
    DEFAULT_CATALOG,
    Address,
    ColumnInfo,
    DataType,
    NamespacePath,
    NodeType,
    Relation,
    RelationKind,
    RowSecurity,
    SourceInfo,
    SourceType,
)

S, I, F, D, DT, DEC = (  # noqa: E741 - short names keep the tables readable
    DataType.STRING,
    DataType.INTEGER,
    DataType.FLOAT,
    DataType.DATE,
    DataType.DATETIME,
    DataType.DECIMAL,
)

_SHOP: dict[str, list[tuple[str, DataType, str]]] = {
    "customers": [
        ("id", I, "INTEGER"), ("name", S, "TEXT"), ("email", S, "TEXT"), ("country", S, "TEXT"),
        ("region", S, "TEXT"), ("segment", S, "TEXT"), ("signup_date", S, "TEXT"),
    ],
    "products": [
        ("id", I, "INTEGER"), ("sku", S, "TEXT"), ("name", S, "TEXT"), ("category", S, "TEXT"),
        ("unit_cost", F, "REAL"),
    ],
    "orders": [
        ("id", I, "INTEGER"), ("customer_id", I, "INTEGER"), ("order_date", S, "TEXT"),
        ("status", S, "TEXT"),
    ],
    "order_items": [
        ("order_id", I, "INTEGER"), ("product_id", I, "INTEGER"), ("quantity", I, "INTEGER"),
        ("unit_price", F, "REAL"), ("discount", F, "REAL"),
    ],
}  # fmt: skip

_MARKETING: dict[str, list[tuple[str, DataType, str]]] = {
    "campaigns": [
        ("id", I, "INTEGER"), ("name", S, "VARCHAR"), ("channel", S, "VARCHAR"),
        ("start_date", D, "DATE"), ("end_date", D, "DATE"), ("region", S, "VARCHAR"),
    ],
    "ad_spend_daily": [
        ("campaign_id", I, "INTEGER"), ("date", D, "DATE"), ("impressions", I, "BIGINT"),
        ("clicks", I, "BIGINT"), ("spend_usd", DEC, "DECIMAL(12,2)"),
    ],
    "attributed_orders": [
        ("order_id", I, "INTEGER"), ("campaign_id", I, "INTEGER"), ("touch_ts", DT, "TIMESTAMP"),
    ],
}  # fmt: skip

TAGS = {Address("shop", DEFAULT_CATALOG, "main", "customers"): {"email": frozenset({"pii"})}}
REQUIRED = {Address("shop", DEFAULT_CATALOG, "main", "customers")}


def demo_relations() -> list[Relation]:
    out: list[Relation] = []
    for source, st, tables in (
        ("shop", SourceType.SQLITE, _SHOP),
        ("marketing", SourceType.DUCKDB, _MARKETING),
    ):
        for table, cols in tables.items():
            addr = Address(source, DEFAULT_CATALOG, "main", table)
            tags = TAGS.get(addr, {})
            out.append(
                Relation(
                    address=addr,
                    kind=RelationKind.TABLE,
                    columns=tuple(
                        ColumnInfo(n, t, native, tags=tags.get(n, frozenset()))
                        for n, t, native in cols
                    ),
                    source_type=st,
                    backend_name=("main", table),
                    row_security=RowSecurity.REQUIRED if addr in REQUIRED else RowSecurity.OPTIONAL,
                )
            )
    return out


def demo_sources() -> dict[str, SourceInfo]:
    return {
        "shop": SourceInfo("shop", SourceType.SQLITE, "sqlite", default_schema="main"),
        "marketing": SourceInfo(
            "marketing", SourceType.DUCKDB, "duckdb",
            native_catalogs=("marketing",), default_schema="main",
        ),
    }  # fmt: skip


class FakeCatalog:
    """Simplified ``Catalog`` over ``demo_relations()`` plus optional extra relations."""

    def __init__(self, extra: Sequence[Relation] = ()) -> None:
        self._sources = demo_sources()
        self._rels = {r.address: r for r in [*demo_relations(), *extra]}

    @property
    def version(self) -> str:
        return "fake"

    def sources(self) -> Sequence[SourceInfo]:
        return list(self._sources.values())

    def source(self, name: str) -> SourceInfo:
        if name not in self._sources:
            raise WardedError(ErrorCode.UNKNOWN_SOURCE, f"unknown source {name!r}")
        return self._sources[name]

    def children(self, path: NamespacePath) -> Sequence[NamespaceChild]:
        names: dict[str, Relation | None] = {}
        for addr, rel in self._rels.items():
            if path.is_prefix_of(addr.path):
                child = addr.path.parts[path.depth]
                names[child] = rel if path.depth == 3 else None
        node = (NodeType.SOURCE, NodeType.CATALOG, NodeType.SCHEMA, NodeType.RELATION)[path.depth]
        return [
            NamespaceChild(n, path.child(n), node, kind=(r.kind if r else None))
            for n, r in sorted(names.items())
        ]

    def get(self, address: Address) -> Relation:
        if address not in self._rels:
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"unknown relation {address}")
        return self._rels[address]

    def relations(self, *, source: str | None = None) -> Iterator[Relation]:
        return (r for a, r in self._rels.items() if source is None or a.source == source)

    def resolve(
        self,
        name: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind] | None = None,
        source: str | None = None,
    ) -> Relation:
        parts = tuple(p.lower() for p in name.split("."))
        hits = [
            r
            for a, r in self._rels.items()
            if tuple(p.lower() for p in a.path.parts[-len(parts) :]) == parts
            and visible(a.path)
            and (kinds is None or r.kind in kinds)
            and (source is None or a.source == source)
        ]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"unknown relation {name!r}")
        raise WardedError(ErrorCode.AMBIGUOUS_NAME, candidates=sorted(str(h.address) for h in hits))

    def resolve_native(self, source: str, parts: Sequence[str], *, dialect: str) -> Relation | None:
        table = parts[-1].lower()
        for a, r in self._rels.items():
            if a.source == source and a.relation.lower() == table:
                return r
        return None
