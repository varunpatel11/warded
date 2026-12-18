"""Build and validate the semantic registry from model files. Owner: WP-3.

Validation (each failure is CONFIG_INVALID naming file and key path):

- every dataset ``source`` resolves to an exposed physical relation (``physical``)
- every field expression parses in the canonical dialect and references only columns
  of the dataset's relation; field ``datatype`` defaults to the column's type
- measures are aggregate expressions over the dataset's fields, or over fields of
  datasets reachable many-to-one (``dataset.field``); ``additive`` is inferred
  (SUM, COUNT without DISTINCT) unless given
- simple metrics name an existing ``dataset.measure``; ratio/derived metrics reference
  existing metrics; no cycles; ``filter`` parses and references reachable fields
- relationship columns exist on both sides; ``time_dimension`` and
  ``default_time_dimension`` name time fields
- Ossie dataset-scoped ``metrics`` are treated as measures

Namespace: datasets become ``semantic.<domain>.<model>.<dataset>`` (kind MODEL, columns
= non-hidden fields) and metrics ``semantic.<domain>.<model>.<metric>`` (kind METRIC).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from warded.config.loader import LoadedModel
from warded.interfaces import SemanticRegistry
from warded.types import Address, Relation

__all__ = ["build_registry"]


def build_registry(
    models: Sequence[LoadedModel], *, physical: Callable[[Address], Relation | None]
) -> SemanticRegistry:
    """Validate every model against the physical catalog and index it."""
    raise NotImplementedError("WP-3: build_registry")
