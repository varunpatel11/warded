"""The namespace catalog. Owner: WP-1.

Built in two phases because semantic models need physical column types and the
catalog needs the semantic relations:

1. ``build_physical`` introspects every source (bounded by ``expose``) into a
   ``PhysicalCatalog``. A source that fails introspection is kept with status
   ``unavailable`` instead of failing startup.
2. ``warded.semantic.build_registry`` validates models against the physical catalog.
3. ``build_catalog`` merges both into the ``Catalog`` every component reads.

Policy-derived metadata applied here (docs/DESIGN.md section 6.4):

- ``column_tags``: five-part column patterns (``*`` or any ``fnmatch`` glob matches one
  part); every matching pattern adds its tags.
- ``relation_security``: relation patterns of 1-4 parts (fewer parts match a whole
  subtree). The most specific match wins (most literal parts, then most parts); on a
  tie the strictest stance wins (required > optional > none_by_design). Without a match:
  the source's ``row_security`` when set explicitly, else ``policies.defaults``.
- A malformed pattern raises CONFIG_INVALID: silently ignoring a tag pattern could
  leave a sensitive column unmasked.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Final

from warded.catalog.namespace import NamespaceCatalog
from warded.config.loader import LoadedConfig
from warded.config.models import PoliciesFile, SourceConfig
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Catalog, Connector, SemanticRegistry
from warded.ir import IntrospectionScope, SourceSnapshot
from warded.types import (
    CANONICAL_DIALECT,
    DEFAULT_CATALOG,
    RESERVED_PREFIX,
    SEMANTIC_SOURCE,
    Address,
    ColumnInfo,
    Relation,
    RowSecurity,
    SourceInfo,
    SourceStatus,
    SourceType,
    split_path,
)

__all__ = ["NamespaceCatalog", "PhysicalCatalog", "build_catalog", "build_physical"]

_log = logging.getLogger(__name__)

MULTI_CATALOG: Final = frozenset({SourceType.SNOWFLAKE, SourceType.BIGQUERY, SourceType.DATABRICKS})
"""Backends whose own catalog level becomes the namespace catalog."""

_STRICTNESS: Final = {
    RowSecurity.REQUIRED: 2,
    RowSecurity.OPTIONAL: 1,
    RowSecurity.NONE_BY_DESIGN: 0,
}


@dataclass(frozen=True)
class PhysicalCatalog:
    """Physical relations by address, per-source info and the raw snapshots."""

    sources: Mapping[str, SourceInfo]
    relations: Mapping[Address, Relation]
    snapshots: Mapping[str, SourceSnapshot]

    def lookup(self, address: Address) -> Relation | None:
        return self.relations.get(address)


# --------------------------------------------------------------------------- patterns


def _pattern(text: str, *, sizes: range, what: str) -> tuple[str, ...]:
    try:
        parts = split_path(text)
    except ValueError as exc:
        raise _config_error(f"policies.yaml {what} pattern '{text}': {exc}") from None
    if len(parts) not in sizes:
        want = f"{sizes.start}" if len(sizes) == 1 else f"{sizes.start}-{sizes.stop - 1}"
        raise _config_error(f"policies.yaml {what} pattern '{text}' needs {want} dotted parts.")
    return parts


def _config_error(message: str) -> WardedError:
    return WardedError(ErrorCode.CONFIG_INVALID, message)


def _is_literal(part: str) -> bool:
    return not any(ch in part for ch in "*?[")


def _matches(pattern: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    return len(parts) >= len(pattern) and all(
        fnmatchcase(p, pat) for pat, p in zip(pattern, parts, strict=False)
    )


class _PolicyMetadata:
    """Pre-parsed ``column_tags`` and ``relation_security`` patterns."""

    def __init__(self, policies: PoliciesFile) -> None:
        self.default_stance = policies.defaults.row_security
        self.column_tags = [
            (_pattern(p, sizes=range(5, 6), what="column_tags"), frozenset(tags))
            for p, tags in policies.column_tags.items()
        ]
        self.relation_security = [
            (_pattern(p, sizes=range(1, 5), what="relation_security"), stance)
            for p, stance in policies.relation_security.items()
        ]

    def tags(self, address: Address, column: str) -> frozenset[str]:
        parts = (*address.path.parts, column)
        out: set[str] = set()
        for pattern, tags in self.column_tags:
            if _matches(pattern, parts):
                out |= tags
        return frozenset(out)

    def stance(self, address: Address, source: SourceConfig) -> RowSecurity:
        parts = address.path.parts
        best: tuple[int, int, int] | None = None
        chosen: RowSecurity | None = None
        for pattern, stance in self.relation_security:
            if not _matches(pattern, parts):
                continue
            rank = (sum(map(_is_literal, pattern)), len(pattern), _STRICTNESS[stance])
            if best is None or rank > best:
                best, chosen = rank, stance
        if chosen is not None:
            return chosen
        if "row_security" in source.model_fields_set:
            return source.row_security
        return self.default_stance


# --------------------------------------------------------------------------- build


def _scope(source: SourceConfig) -> IntrospectionScope:
    expose = source.expose
    return IntrospectionScope(
        schemas=tuple(expose.schemas) if expose.schemas is not None else None,
        include=tuple(expose.include),
        exclude=tuple(expose.exclude),
        views=expose.views,
        max_relations=expose.max_relations,
    )


def _relations(
    source: SourceConfig, snapshot: SourceSnapshot, meta: _PolicyMetadata
) -> list[Relation]:
    source_type = SourceType(source.type)
    out: list[Relation] = []
    for snap in snapshot.relations:
        if any(p.lower().startswith(RESERVED_PREFIX) for p in (snap.schema, snap.name)):
            _log.warning(
                "source %s: skipping reserved name %s.%s", source.name, snap.schema, snap.name
            )
            continue
        native_catalog = snap.native_catalog or snapshot.native_catalog
        if source_type in MULTI_CATALOG and native_catalog:
            catalog = native_catalog
            backend_name: tuple[str, ...] = (native_catalog, snap.schema, snap.name)
        else:
            catalog = DEFAULT_CATALOG
            backend_name = (snap.schema, snap.name)
        address = Address(source.name, catalog, snap.schema, snap.name)
        columns = tuple(
            ColumnInfo(
                name=c.name,
                data_type=c.data_type,
                native_type=c.native_type,
                nullable=c.nullable,
                description=c.description,
                tags=meta.tags(address, c.name),
            )
            for c in snap.columns
        )
        out.append(
            Relation(
                address=address,
                kind=snap.kind,
                columns=columns,
                description=snap.description,
                source_type=source_type,
                backend_name=backend_name,
                row_security=meta.stance(address, source),
            )
        )
    return out


def _check_names(sources: Iterable[str], relations: Iterable[Relation]) -> None:
    """Source names must not equal any schema name (cross-source SQL stays unambiguous)."""
    by_lower = {s.lower(): s for s in sources}
    clashes = sorted(
        {
            f"source '{by_lower[r.address.schema.lower()]}' and schema '{r.address}'"
            for r in relations
            if r.address.schema.lower() in by_lower
        }
    )
    if clashes:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"A source name equals a schema name: {clashes[0]}"
            + (f" (+{len(clashes) - 1} more)" if len(clashes) > 1 else "")
            + ". Rename the source.",
            details={"clashes": list(clashes)},
        )


def build_physical(
    config: LoadedConfig,
    connectors: Mapping[str, Connector],
    *,
    snapshots: Mapping[str, SourceSnapshot | None] | None = None,
) -> PhysicalCatalog:
    """Introspect every source and map snapshots to namespace relations.

    Rules: single-catalog backends use catalog ``default``; ``backend_name`` holds the
    parts needed in backend SQL; ``row_security`` comes from ``policies.relation_security``
    patterns, then the source default; ``column_tags`` patterns from policies.yaml are
    applied to ``ColumnInfo.tags``. Raises CONFIG_INVALID when a source name equals any
    schema name (names must not be ambiguous in cross-source SQL).

    ``snapshots`` replaces introspection (a sandbox worker rebuilds the server's catalog
    from the server's snapshots): a source without one is unavailable.
    """
    meta = _PolicyMetadata(config.policies)
    sources: dict[str, SourceInfo] = {}
    relations: dict[Address, Relation] = {}
    taken: dict[str, SourceSnapshot] = {}
    for source in config.sources.sources:
        connector = connectors.get(source.name)
        status = SourceStatus.OK
        snapshot: SourceSnapshot | None = None
        if connector is None:
            status = SourceStatus.UNAVAILABLE
            _log.warning("source %s: no connector; marked unavailable", source.name)
        elif snapshots is not None:
            snapshot = snapshots.get(source.name)
            if snapshot is None:
                status = SourceStatus.UNAVAILABLE
        else:
            try:
                snapshot = connector.introspect(_scope(source))
            except WardedError as exc:
                status = SourceStatus.UNAVAILABLE
                _log.warning(
                    "source %s: introspection failed (%s: %s); marked unavailable",
                    source.name,
                    exc.code,
                    exc.message,
                )
        if snapshot is not None:
            if snapshot.truncated and snapshots is None:
                _log.warning(
                    "source %s: more than expose.max_relations=%d relations; list truncated",
                    source.name,
                    source.expose.max_relations,
                )
            taken[source.name] = snapshot
            for rel in _relations(source, snapshot, meta):
                relations[rel.address] = rel
        sources[source.name] = SourceInfo(
            name=source.name,
            source_type=SourceType(source.type),
            dialect=connector.dialect if connector is not None else str(source.type),
            description=source.description,
            status=status,
            federation=source.federation,
            native_catalogs=(
                (snapshot.native_catalog,) if snapshot and snapshot.native_catalog else ()
            ),
            default_schema=snapshot.default_schema if snapshot else None,
            truncated=bool(snapshot and snapshot.truncated),
        )
    _check_names(sources, relations.values())
    return PhysicalCatalog(sources=sources, relations=relations, snapshots=taken)


def _fingerprint(physical: PhysicalCatalog) -> list[object]:
    srcs = [
        [s.name, s.source_type, s.dialect, s.status, s.federation, list(s.native_catalogs),
         s.default_schema, s.description]
        for s in sorted(physical.sources.values(), key=lambda s: s.name)
    ]  # fmt: skip
    rels = [
        [str(r.address), r.kind, list(r.backend_name), r.row_security, r.description,
         [[c.name, c.data_type, c.native_type, c.nullable, sorted(c.tags)] for c in r.columns]]
        for r in sorted(physical.relations.values(), key=lambda r: r.address)
    ]  # fmt: skip
    return [srcs, rels]


def build_catalog(physical: PhysicalCatalog, registry: SemanticRegistry) -> Catalog:
    """Merge physical relations and the registry's semantic relations into one tree."""
    semantic = list(registry.relations())
    wrong = [str(r.address) for r in semantic if r.address.source != SEMANTIC_SOURCE]
    if wrong:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"Semantic relation {wrong[0]} is not under the '{SEMANTIC_SOURCE}' source.",
        )
    sources = dict(physical.sources)
    if semantic or registry.models():
        sources[SEMANTIC_SOURCE] = SourceInfo(
            name=SEMANTIC_SOURCE,
            source_type=None,
            dialect=CANONICAL_DIALECT,
            description="Curated models and metrics.",
        )
    _check_names(sources, [*physical.relations.values(), *semantic])
    digest = hashlib.sha256(
        json.dumps([_fingerprint(physical), registry.version], default=str).encode()
    ).hexdigest()[:32]
    return NamespaceCatalog(
        sources, [*physical.relations.values(), *semantic], version=f"sha256:{digest}"
    )
