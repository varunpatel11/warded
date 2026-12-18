"""WP-1 tests: building the physical catalog and merging the semantic registry."""

from __future__ import annotations

import dataclasses
from collections.abc import Sequence
from pathlib import Path

import pytest

from support.demo_catalog import demo_relations, demo_sources
from warded.catalog import PhysicalCatalog, build_catalog, build_physical
from warded.catalog.namespace import NamespaceCatalog
from warded.config import LoadedConfig
from warded.config.models import PoliciesFile
from warded.connectors import create_connector
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Connector
from warded.ir import (
    IntrospectionScope,
    SnapshotColumn,
    SnapshotRelation,
    SourceSnapshot,
)
from warded.types import (
    Address,
    DataType,
    NamespacePath,
    Relation,
    RelationKind,
    RowSecurity,
    SourceStatus,
    SourceType,
)


class FakeConnector:
    """Returns a fixed snapshot (or raises) and records the scope it was asked for."""

    def __init__(
        self,
        name: str,
        snapshot: SourceSnapshot | None = None,
        *,
        error: WardedError | None = None,
        dialect: str = "sqlite",
    ) -> None:
        self._name, self._snapshot, self._error, self._dialect = name, snapshot, error, dialect
        self.scopes: list[IntrospectionScope] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def source_type(self) -> SourceType:
        return SourceType.SQLITE

    @property
    def dialect(self) -> str:
        return self._dialect

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        self.scopes.append(scope)
        if self._error is not None:
            raise self._error
        assert self._snapshot is not None
        return self._snapshot

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> object:
        raise AssertionError("build_physical must not execute queries")

    def ping(self) -> None:
        pass

    def close(self) -> None:
        pass


class FakeRegistry:
    def __init__(self, relations: Sequence[Relation], version: str = "reg-1") -> None:
        self._relations, self._version = list(relations), version

    @property
    def version(self) -> str:
        return self._version

    def models(self) -> list[object]:
        return []

    def relations(self) -> list[Relation]:
        return self._relations


def _snapshot(source: str, tables: dict[str, list[str]], schema: str = "main") -> SourceSnapshot:
    return SourceSnapshot(
        source=source,
        relations=tuple(
            SnapshotRelation(
                schema=schema,
                name=t,
                kind=RelationKind.TABLE,
                columns=tuple(SnapshotColumn(c, "TEXT", DataType.STRING) for c in cols),
            )
            for t, cols in tables.items()
        ),
        default_schema=schema,
    )


def _with_policies(cfg: LoadedConfig, **changes: object) -> LoadedConfig:
    data = cfg.policies.model_dump(mode="json", by_alias=True, exclude_none=True)
    data.update(changes)
    return dataclasses.replace(cfg, policies=PoliciesFile.model_validate(data))


def _demo_connectors(cfg: LoadedConfig) -> dict[str, Connector]:
    return {
        s.name: create_connector(s, project_dir=cfg.project_dir, limits=cfg.project.limits)
        for s in cfg.sources.sources
    }


# --------------------------------------------------------------------------- demo


def test_demo_physical_catalog_matches_reference(
    demo_config: LoadedConfig, demo_data: Path
) -> None:
    physical = build_physical(demo_config, _demo_connectors(demo_config))
    want = {r.address: r for r in demo_relations()}
    assert set(physical.relations) == set(want)
    for address, rel in physical.relations.items():
        ref = want[address]
        assert rel.kind is ref.kind
        assert rel.backend_name == ref.backend_name
        assert rel.row_security is ref.row_security
        assert rel.source_type is ref.source_type
        assert [(c.name, c.data_type, c.native_type, c.tags) for c in rel.columns] == [
            (c.name, c.data_type, c.native_type, c.tags) for c in ref.columns
        ]
    for name, info in demo_sources().items():
        got = physical.sources[name]
        assert (got.dialect, got.native_catalogs, got.default_schema, got.status) == (
            info.dialect,
            info.native_catalogs,
            info.default_schema,
            SourceStatus.OK,
        )
    assert set(physical.snapshots) == {"shop", "marketing"}
    assert physical.lookup(Address("shop", "default", "main", "orders")) is not None


def test_demo_catalog_merges_semantic_relations(demo_config: LoadedConfig, demo_data: Path) -> None:
    physical = build_physical(demo_config, _demo_connectors(demo_config))
    metric = Relation(Address("semantic", "default", "commerce", "revenue"), RelationKind.METRIC)
    catalog = build_catalog(physical, FakeRegistry([metric]))
    assert [c.name for c in catalog.children(NamespacePath())] == ["marketing", "semantic", "shop"]
    assert catalog.resolve("revenue", visible=lambda _: True).address == metric.address
    other = build_catalog(physical, FakeRegistry([metric], version="reg-2"))
    assert catalog.version != other.version  # registry changes move the version


# --------------------------------------------------------------------------- rules


def test_scope_comes_from_expose(demo_config: LoadedConfig) -> None:
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"]}))
    mkt = FakeConnector(
        "marketing", _snapshot("marketing", {"campaigns": ["id"]}), dialect="duckdb"
    )
    build_physical(demo_config, {"shop": shop, "marketing": mkt})
    assert shop.scopes == [IntrospectionScope()]


def test_failed_introspection_keeps_the_source_unavailable(demo_config: LoadedConfig) -> None:
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"]}))
    down = FakeConnector(
        "marketing", error=WardedError(ErrorCode.SOURCE_UNAVAILABLE), dialect="duckdb"
    )
    physical = build_physical(demo_config, {"shop": shop, "marketing": down})
    assert physical.sources["marketing"].status is SourceStatus.UNAVAILABLE
    assert physical.sources["marketing"].dialect == "duckdb"
    assert not any(a.source == "marketing" for a in physical.relations)
    catalog = build_catalog(physical, FakeRegistry([]))
    root = {c.name: c for c in catalog.children(NamespacePath())}
    assert root["marketing"].status is SourceStatus.UNAVAILABLE
    assert catalog.children(NamespacePath.parse("marketing")) == []
    assert "semantic" not in root  # no models, no pseudo-source


def test_source_name_equal_to_schema_name_is_rejected(demo_config: LoadedConfig) -> None:
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"]}, schema="marketing"))
    mkt = FakeConnector("marketing", _snapshot("marketing", {"campaigns": ["id"]}))
    with pytest.raises(WardedError) as exc:
        build_physical(demo_config, {"shop": shop, "marketing": mkt})
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    assert "marketing" in exc.value.message


def test_model_named_like_a_source_is_rejected(demo_config: LoadedConfig) -> None:
    physical = PhysicalCatalog(sources=dict(demo_sources()), relations={}, snapshots={})
    clash = Relation(Address("semantic", "default", "shop", "revenue"), RelationKind.METRIC)
    with pytest.raises(WardedError) as exc:
        build_catalog(physical, FakeRegistry([clash]))
    assert exc.value.code is ErrorCode.CONFIG_INVALID


def test_policy_tags_and_row_security_patterns(demo_config: LoadedConfig) -> None:
    cfg = _with_policies(
        demo_config,
        column_tags={
            "shop.default.main.customers.email": ["pii"],
            "*.*.*.*.ssn": ["secret"],
            "shop.*.main.customers.e*": ["contact"],
        },
        relation_security={
            "shop": "none_by_design",
            "shop.*.*.*": "optional",
            "shop.default.main.customers": "required",
        },
    )
    shop = FakeConnector(
        "shop", _snapshot("shop", {"customers": ["id", "email", "ssn"], "orders": ["ssn"]})
    )
    mkt = FakeConnector("marketing", _snapshot("marketing", {"campaigns": ["id"]}))
    physical = build_physical(cfg, {"shop": shop, "marketing": mkt})
    customers = physical.relations[Address("shop", "default", "main", "customers")]
    tags = {c.name: c.tags for c in customers.columns}
    assert tags == {
        "id": frozenset(),
        "email": frozenset({"pii", "contact"}),
        "ssn": frozenset({"secret"}),
    }
    assert customers.row_security is RowSecurity.REQUIRED
    orders = physical.relations[Address("shop", "default", "main", "orders")]
    assert orders.row_security is RowSecurity.OPTIONAL  # 4-part glob beats the 1-part prefix
    assert orders.columns[0].tags == frozenset({"secret"})
    campaigns = physical.relations[Address("marketing", "default", "main", "campaigns")]
    assert campaigns.row_security is RowSecurity.OPTIONAL  # policies default


def test_policy_default_and_explicit_source_stance(demo_config: LoadedConfig) -> None:
    sources = demo_config.sources.model_copy(
        update={
            "sources": [
                s.model_copy(update={"row_security": RowSecurity.NONE_BY_DESIGN})
                if s.name == "marketing"
                else s
                for s in demo_config.sources.sources
            ]
        }
    )
    marketing = next(s for s in sources.sources if s.name == "marketing")
    marketing.model_fields_set.add("row_security")
    cfg = dataclasses.replace(
        _with_policies(demo_config, defaults={"row_security": "required"}), sources=sources
    )
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"]}))
    mkt = FakeConnector("marketing", _snapshot("marketing", {"campaigns": ["id"]}))
    physical = build_physical(cfg, {"shop": shop, "marketing": mkt})
    assert physical.relations[Address("shop", "default", "main", "orders")].row_security is (
        RowSecurity.REQUIRED
    )
    assert physical.relations[
        Address("marketing", "default", "main", "campaigns")
    ].row_security is (RowSecurity.NONE_BY_DESIGN)


@pytest.mark.parametrize(
    "patterns",
    [
        {"column_tags": {"shop.default.main.customers": ["pii"]}},
        {"relation_security": {"a.b.c.d.e": "required"}},
    ],
)
def test_malformed_patterns_fail_closed(
    demo_config: LoadedConfig, patterns: dict[str, object]
) -> None:
    cfg = _with_policies(demo_config, **patterns)
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"]}))
    with pytest.raises(WardedError) as exc:
        build_physical(cfg, {"shop": shop})
    assert exc.value.code is ErrorCode.CONFIG_INVALID


def test_reserved_names_are_never_catalogued(demo_config: LoadedConfig) -> None:
    shop = FakeConnector("shop", _snapshot("shop", {"orders": ["id"], "__warded_s1": ["id"]}))
    physical = build_physical(demo_config, {"shop": shop})
    assert {a.relation for a in physical.relations} == {"orders"}


def test_multi_catalog_backends_keep_their_catalog() -> None:
    from warded.catalog import _PolicyMetadata, _relations
    from warded.config.models import SnowflakeSource

    source = SnowflakeSource(
        type="snowflake", name="snow", account="a", user="u", warehouse="w", database="ANALYTICS"
    )
    snap = dataclasses.replace(
        _snapshot("snow", {"ORDERS": ["ID"]}, schema="PUBLIC"), native_catalog="ANALYTICS"
    )
    meta = _PolicyMetadata(PoliciesFile.model_validate({"roles": {}}))
    (rel,) = _relations(source, snap, meta)
    assert rel.address == Address("snow", "ANALYTICS", "PUBLIC", "ORDERS")
    assert rel.backend_name == ("ANALYTICS", "PUBLIC", "ORDERS")


def test_catalog_rejects_duplicate_and_orphan_relations() -> None:
    rel = demo_relations()[0]
    with pytest.raises(WardedError):
        NamespaceCatalog(demo_sources(), [rel, rel], version="v")
    orphan = Relation(Address("nowhere", "default", "main", "t"), RelationKind.TABLE)
    with pytest.raises(WardedError):
        NamespaceCatalog(demo_sources(), [orphan], version="v")
