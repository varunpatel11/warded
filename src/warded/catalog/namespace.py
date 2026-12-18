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
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence

from warded.interfaces import NamespaceChild, Visibility
from warded.types import Address, NamespacePath, Relation, RelationKind, SourceInfo

__all__ = ["NamespaceCatalog"]


class NamespaceCatalog:
    """Implements ``warded.interfaces.Catalog``. Immutable after construction."""

    def __init__(
        self,
        sources: Mapping[str, SourceInfo],
        relations: Sequence[Relation],
        *,
        version: str,
    ) -> None:
        raise NotImplementedError("WP-1: NamespaceCatalog")

    @property
    def version(self) -> str:
        raise NotImplementedError

    def sources(self) -> Sequence[SourceInfo]:
        raise NotImplementedError

    def source(self, name: str) -> SourceInfo:
        raise NotImplementedError

    def children(self, path: NamespacePath) -> Sequence[NamespaceChild]:
        raise NotImplementedError

    def get(self, address: Address) -> Relation:
        raise NotImplementedError

    def relations(self, *, source: str | None = None) -> Iterator[Relation]:
        raise NotImplementedError

    def resolve(
        self,
        name: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind] | None = None,
        source: str | None = None,
    ) -> Relation:
        raise NotImplementedError

    def resolve_native(self, source: str, parts: Sequence[str], *, dialect: str) -> Relation | None:
        raise NotImplementedError
