"""Function allow-lists per dialect. Owner: WP-2.

Policy (deny by default):

- Typed SQLGlot function nodes are allowed unless their class is in ``DENIED_TYPED``
  (file, network, extension, system and catalog readers, sleeps, sequence writers).
- ``exp.Anonymous`` functions (names SQLGlot does not model) are allowed only when the
  lower-cased name is in ``ANONYMOUS_ALLOWED[dialect]``.
- Table-valued functions (a function in FROM/JOIN position) are denied unless in
  ``TABLE_FUNCTIONS_ALLOWED[dialect]`` (empty by default: ``range``,
  ``generate_series``, ``pragma_*``, ``duckdb_*``, ``read_*``, ``sqlite_scan`` are denied).
- Mask helpers (``warded_*``) are never callable from caller SQL.

Tune with the attack corpus: ``fn-*``/``ns-*``/``res-*`` must be denied and every
``ok-*``/``mask-*`` control must pass.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from sqlglot import exp

__all__ = ["ANONYMOUS_ALLOWED", "TABLE_FUNCTIONS_ALLOWED", "check_function", "denied_typed"]

ANONYMOUS_ALLOWED: Final[Mapping[str, frozenset[str]]] = {
    # Seed lists; WP-2 completes them against the corpus.
    "sqlite": frozenset({"printf", "format", "unicode", "instr", "date", "datetime", "julianday"}),
    "duckdb": frozenset({"strftime", "date_part", "list_value"}),
}
"""Lower-cased names of untyped functions callers may use, per dialect."""

TABLE_FUNCTIONS_ALLOWED: Final[Mapping[str, frozenset[str]]] = {}
"""Table functions callers may use, per dialect. Empty: none."""


def denied_typed() -> frozenset[type[exp.Expr]]:
    """SQLGlot function classes that are never allowed (e.g. ReadCSV and other readers)."""
    raise NotImplementedError("WP-2: denied_typed")


def check_function(node: exp.Expr, *, dialect: str, in_from: bool) -> str | None:
    """Return the offending function name if ``node`` is not allowed, else None."""
    raise NotImplementedError("WP-2: check_function")
