"""``NamespaceCatalog``: the ``Catalog`` implementation. Owner: WP-1.

Resolution rules (docs/DESIGN.md section 5.3):

- ``resolve``: full four-part address, or 1-3 trailing parts matched against every
  relation the caller may discover. Exact match first; if none, case-insensitive.
  Exactly one match wins; otherwise UNKNOWN_RELATION or AMBIGUOUS_NAME, with
  candidates drawn only from visible relations (at most 10, sorted).
- ``resolve_native``: inside one source, normalise identifiers with the dialect's
  SQLGlot normalization strategy (SQLite and DuckDB: case-insensitive; Postgres: lower
  unquoted, keep quoted; Snowflake: upper unquoted; MySQL: case-sensitive), then
  accept ``table``, ``schema.table`` and ``native_catalog.schema.table``.
- Never apply Unicode normalization (NFKC): a homoglyph is a different name.
- Identifiers starting with ``__warded`` never resolve.

Implementation notes:

- ``resolve_native`` receives identifier text without quoting information. It tries an
  exact match first, then the dialect's folding (case-insensitive dialects compare
  lower-cased; Postgres folds to lower and Snowflake to upper; case-sensitive dialects
  and unknown dialects match exactly). A single-part name looks in the source's default
  schema; without one it must be unique across the source's schemas.
- Case folding uses ``str.lower``/``str.upper`` only; there is no Unicode normalization.
- System tables are never catalogued (connectors skip them), so they never resolve.
"""

from __future__ import annotations

import difflib
from collections.abc import Callable, Iterator, Mapping, Sequence
from typing import Final

from sqlglot.dialects.dialect import Dialect, NormalizationStrategy

from warded.errors import ErrorCode, WardedError
from warded.interfaces import NamespaceChild, Visibility
from warded.types import (
    RESERVED_PREFIX,
    SEMANTIC_SOURCE,
    Address,
    NamespacePath,
    NodeType,
    Relation,
    RelationKind,
    SourceInfo,
    split_path,
)

__all__ = ["NamespaceCatalog"]

MAX_CANDIDATES: Final = 10
_RESERVED: Final = RESERVED_PREFIX.lower()


def _reserved(part: str) -> bool:
    return part.lower().startswith(_RESERVED)


_Fold = Callable[[str], str]


def _same(text: str) -> str:
    return text


def _folding(dialect: str) -> tuple[_Fold, _Fold] | None:
    """``(fold the written name, fold the catalogued name)`` for the dialect's identifier
    rules, or ``None`` when only exact matches count (case-sensitive or unknown dialect).

    Case-insensitive dialects compare both sides lower-cased. Postgres and Snowflake fold
    the written (unquoted) name only, so ``ORDERS`` finds ``orders`` on Postgres but never
    a mixed-case ``"Orders"`` table.
    """
    try:
        strategy = Dialect.get_or_raise(dialect).NORMALIZATION_STRATEGY
    except ValueError:
        return None
    if strategy in (
        NormalizationStrategy.CASE_INSENSITIVE,
        NormalizationStrategy.CASE_INSENSITIVE_EXCEPT_TABLES,
    ):
        return str.lower, str.lower
    if strategy is NormalizationStrategy.LOWERCASE:
        return str.lower, _same
    if strategy is NormalizationStrategy.UPPERCASE:
        return str.upper, _same
    return None


class NamespaceCatalog:
    """Implements ``warded.interfaces.Catalog``. Immutable after construction."""

    def __init__(
        self,
        sources: Mapping[str, SourceInfo],
        relations: Sequence[Relation],
        *,
        version: str,
    ) -> None:
        self._version = version
        self._sources: dict[str, SourceInfo] = dict(sorted(sources.items()))
        by_address: dict[Address, Relation] = {}
        for rel in relations:
            if rel.address.source not in self._sources:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID,
                    f"Relation {rel.address} belongs to unknown source '{rel.address.source}'.",
                )
            if rel.address in by_address:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID, f"Relation {rel.address} is defined twice."
                )
            by_address[rel.address] = rel
        self._relations: dict[Address, Relation] = dict(sorted(by_address.items()))
        # tree: path -> sorted child names (paths of depth 0..3)
        tree: dict[NamespacePath, set[str]] = {NamespacePath(): set(self._sources)}
        for addr in self._relations:
            parts = addr.path.parts
            for depth in range(1, 4):
                tree.setdefault(NamespacePath(parts[:depth]), set()).add(parts[depth])
        self._tree: dict[NamespacePath, tuple[str, ...]] = {
            path: tuple(sorted(names)) for path, names in tree.items()
        }

    # ------------------------------------------------------------------ tree

    @property
    def version(self) -> str:
        return self._version

    def sources(self) -> Sequence[SourceInfo]:
        return list(self._sources.values())

    def source(self, name: str) -> SourceInfo:
        info = self._sources.get(name)
        if info is None:
            raise WardedError(ErrorCode.UNKNOWN_SOURCE, f"No source named '{name}'.")
        return info

    def children(self, path: NamespacePath) -> Sequence[NamespaceChild]:
        info = self.source(path.parts[0]) if path.depth >= 1 else None
        if path.depth == 4:
            self.get(path.to_address())
            return []
        names = self._tree.get(path)
        if names is None:
            if path.depth == 1:
                return []  # a source with no relations (e.g. unavailable)
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"No namespace node '{path}'.")
        out: list[NamespaceChild] = []
        for name in names:
            child = path.child(name)
            if path.depth == 0:
                src = self._sources[name]
                out.append(
                    NamespaceChild(
                        name=name,
                        path=child,
                        node_type=NodeType.SOURCE,
                        description=src.description,
                        source_type=src.source_type,
                        status=src.status,
                    )
                )
            elif path.depth == 3:
                rel = self._relations[child.to_address()]
                out.append(
                    NamespaceChild(
                        name=name,
                        path=child,
                        node_type=NodeType.RELATION,
                        kind=rel.kind,
                        description=rel.description,
                        source_type=rel.source_type,
                    )
                )
            else:
                node = NodeType.CATALOG if path.depth == 1 else NodeType.SCHEMA
                out.append(
                    NamespaceChild(
                        name=name,
                        path=child,
                        node_type=node,
                        source_type=info.source_type if info else None,
                    )
                )
        return out

    def get(self, address: Address) -> Relation:
        rel = self._relations.get(address)
        if rel is None:
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"No relation '{address}'.")
        return rel

    def relations(self, *, source: str | None = None) -> Iterator[Relation]:
        return (r for a, r in self._relations.items() if source is None or a.source == source)

    # ------------------------------------------------------------------ resolution

    def resolve(
        self,
        name: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind] | None = None,
        source: str | None = None,
    ) -> Relation:
        try:
            parts = split_path(name)
        except ValueError:
            parts = ()
        pool = [
            r
            for a, r in self._relations.items()
            if (kinds is None or r.kind in kinds)
            and (source is None or a.source == source)
            and visible(a.path)
        ]
        if not 1 <= len(parts) <= 4 or any(_reserved(p) for p in parts):
            raise self._unknown(name, parts, pool)

        def tail(rel: Relation, fold: _Fold | None) -> tuple[str, ...]:
            got = rel.address.path.parts[-len(parts) :]
            return tuple(fold(p) for p in got) if fold else got

        hits = [r for r in pool if tail(r, None) == parts]
        if not hits:
            folded = tuple(p.lower() for p in parts)
            hits = [r for r in pool if tail(r, str.lower) == folded]
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise self._unknown(name, parts, pool)
        candidates = sorted(str(r.address) for r in hits)[:MAX_CANDIDATES]
        raise WardedError(
            ErrorCode.AMBIGUOUS_NAME,
            f"Name '{name}' matches {len(hits)} relations.",
            candidates=candidates,
            details={"name": name, "matches": len(hits)},
        )

    def _unknown(self, name: str, parts: tuple[str, ...], pool: list[Relation]) -> WardedError:
        candidates: list[str] = []
        if parts and not any(_reserved(p) for p in parts):
            wanted = parts[-1].lower()
            scored = [
                (difflib.SequenceMatcher(None, wanted, r.address.relation.lower()).ratio(), r)
                for r in pool
            ]
            close = [r for score, r in scored if score >= 0.6]
            candidates = sorted(str(r.address) for r in close)[:MAX_CANDIDATES]
        return WardedError(
            ErrorCode.UNKNOWN_RELATION,
            f"No visible relation named '{name}'.",
            candidates=candidates,
            details={"name": name},
        )

    def resolve_native(self, source: str, parts: Sequence[str], *, dialect: str) -> Relation | None:
        info = self._sources.get(source)
        if info is None or source == SEMANTIC_SOURCE or not 1 <= len(parts) <= 3:
            return None
        if any(p == "" or _reserved(p) for p in parts):
            return None
        rels = [r for r in self.relations(source=source) if r.is_physical]
        hit = self._native_match(info, rels, tuple(parts), (_same, _same))
        if hit is not None:
            return hit
        folding = _folding(dialect)
        if folding is None:
            return None
        return self._native_match(info, rels, tuple(parts), folding)

    @staticmethod
    def _native_match(
        info: SourceInfo,
        rels: list[Relation],
        parts: tuple[str, ...],
        folding: tuple[_Fold, _Fold],
    ) -> Relation | None:
        written, stored = folding
        *prefix, table = (written(p) for p in parts)
        catalog = prefix[0] if len(prefix) == 2 else None
        schema = prefix[-1] if prefix else None

        def schema_ok(rel: Relation) -> bool:
            if schema is not None:
                return stored(rel.address.schema) == schema
            if info.default_schema is not None:  # bare table: the default schema only
                return rel.address.schema == info.default_schema
            return True  # no default schema: must be unique across schemas

        if catalog is not None and catalog not in {stored(c) for c in info.native_catalogs}:
            return None
        hits = [r for r in rels if stored(r.address.relation) == table and schema_ok(r)]
        if catalog is not None and len(hits) > 1:
            hits = [r for r in hits if stored(r.address.catalog) == catalog] or hits
        return hits[0] if len(hits) == 1 else None
