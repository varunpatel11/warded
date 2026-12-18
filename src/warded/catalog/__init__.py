"""The namespace catalog. Owner: WP-1.

Built in two phases because semantic models need physical column types and the
catalog needs the semantic relations:

1. ``build_physical`` introspects every source (bounded by ``expose``) into a
   ``PhysicalCatalog``. A source that fails introspection is kept with status
   ``unavailable`` instead of failing startup.
2. ``warded.semantic.build_registry`` validates models against the physical catalog.
3. ``build_catalog`` merges both into the ``Catalog`` every component reads.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from warded.config.loader import LoadedConfig
from warded.interfaces import Catalog, Connector, SemanticRegistry
from warded.ir import SourceSnapshot
from warded.types import Address, Relation, SourceInfo

__all__ = ["PhysicalCatalog", "build_catalog", "build_physical"]


@dataclass(frozen=True)
class PhysicalCatalog:
    """Physical relations by address, per-source info and the raw snapshots."""

    sources: Mapping[str, SourceInfo]
    relations: Mapping[Address, Relation]
    snapshots: Mapping[str, SourceSnapshot]

    def lookup(self, address: Address) -> Relation | None:
        return self.relations.get(address)


def build_physical(config: LoadedConfig, connectors: Mapping[str, Connector]) -> PhysicalCatalog:
    """Introspect every source and map snapshots to namespace relations.

    Rules: single-catalog backends use catalog ``default``; ``backend_name`` holds the
    parts needed in backend SQL; ``row_security`` comes from ``policies.relation_security``
    patterns, then the source default; ``column_tags`` patterns from policies.yaml are
    applied to ``ColumnInfo.tags``. Raises CONFIG_INVALID when a source name equals any
    schema name (names must not be ambiguous in cross-source SQL).
    """
    raise NotImplementedError("WP-1: catalog.build_physical")


def build_catalog(physical: PhysicalCatalog, registry: SemanticRegistry) -> Catalog:
    """Merge physical relations and the registry's semantic relations into one tree."""
    raise NotImplementedError("WP-1: catalog.build_catalog")
