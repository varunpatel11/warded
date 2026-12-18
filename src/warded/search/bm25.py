"""BM25 ranking, standard library only. Owner: WP-3.

Documents: one per relation (name, description, synonyms, instructions, column names)
and one per semantic field (``address.field``: name, label, description, synonyms).
Tokenizer: lowercase, split on non-alphanumerics and snake_case, drop a trailing
plural ``s``. Parameters k1 = 1.2, b = 0.75. Ties break by name.
"""

from __future__ import annotations

from typing import Literal

from warded.contracts import SearchHit
from warded.interfaces import Catalog, SemanticRegistry, Visibility
from warded.types import RelationKind

__all__ = ["BM25Index", "build_index"]


class BM25Index:
    """Implements ``warded.interfaces.SearchIndex``."""

    def __init__(self, documents: list[tuple[str, RelationKind | Literal["field"], str]]) -> None:
        """``documents``: (name, kind, text) triples."""
        raise NotImplementedError("WP-3: BM25Index")

    def search(
        self,
        query: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind | Literal["field"]] | None,
        limit: int,
    ) -> list[SearchHit]:
        raise NotImplementedError("WP-3: BM25Index.search")


def build_index(catalog: Catalog, registry: SemanticRegistry) -> BM25Index:
    raise NotImplementedError("WP-3: build_index")
