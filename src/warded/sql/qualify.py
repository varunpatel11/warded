"""Column qualification against a governed schema. Owner: WP-2 (used by WP-4's govern).

``schema`` maps each scan table name (``__warded_s1``) to the columns the role may read,
in order. Qualification expands ``*``, ``t.*``, ``* EXCLUDE (...)``, ``NATURAL JOIN`` and
``USING`` over exactly those columns, so denied columns can never appear through star
expansion, and any explicit reference to a column outside the schema fails.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from sqlglot import exp

from warded.types import DataType

__all__ = ["GovernedSchema", "columns_by_scan", "qualify_columns"]

GovernedSchema = Mapping[str, Sequence[tuple[str, DataType]]]
"""Scan table name -> ordered (column name, type) pairs the role may read."""


def qualify_columns(
    ast: exp.Expr,
    *,
    schema: GovernedSchema,
    denied: Mapping[str, frozenset[str]],
    dialect: str,
) -> exp.Expr:
    """Return a qualified copy of ``ast`` (``sqlglot.optimizer.qualify`` with
    ``validate_qualify_columns``). An unresolved column raises COLUMN_DENIED when it is in
    ``denied`` for a scan in scope (discoverable but not readable), otherwise
    UNKNOWN_COLUMN with candidates from the schema and the reference's ``Position``."""
    raise NotImplementedError("WP-2: qualify_columns")


def columns_by_scan(qualified: exp.Expr) -> dict[str, frozenset[str]]:
    """Scan id -> columns the qualified query reads from that scan (any clause)."""
    raise NotImplementedError("WP-2: columns_by_scan")
