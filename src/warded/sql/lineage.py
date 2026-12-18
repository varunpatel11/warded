"""Column lineage and output types for explain and masked-column flags. Owner: WP-2."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from sqlglot import exp

from warded.sql.qualify import GovernedSchema
from warded.types import DataType

__all__ = ["ColumnLineage", "column_lineage"]


@dataclass(frozen=True, slots=True)
class ColumnLineage:
    output: str
    data_type: DataType
    inputs: tuple[tuple[str, str], ...]  # (scan_id, column) leaves
    transform: Literal["direct", "expression", "aggregate", "window"]


def column_lineage(
    qualified: exp.Expr, *, schema: GovernedSchema, dialect: str
) -> list[ColumnLineage]:
    """One entry per output column, in output order, using ``sqlglot.lineage`` with the
    governed schema (always pass the schema: without it SQLGlot invents placeholder
    leaves). Types come from ``sqlglot.optimizer.annotate_types``; unknown -> OPAQUE."""
    raise NotImplementedError("WP-2: column_lineage")
