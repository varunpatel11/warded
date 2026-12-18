"""Bind SQL table references to catalog relations. Owner: WP-2.

Output: a ``BoundQuery`` whose AST holds scan references (``__warded_<id> AS <alias>``)
instead of physical tables (see ``warded.ir``). Binding is scope-aware: CTE names and
derived-table aliases shadow catalog names exactly as SQL scoping does (use
``sqlglot.optimizer.scope``), so ``WITH campaigns AS (SELECT * FROM main.campaigns)
SELECT * FROM campaigns`` binds only the inner reference.

Reference forms (docs/DESIGN.md section 5.3):

Pinned call (``source`` given; SQL in the source's native dialect)
    ``table``, ``schema.table``, ``native_catalog.schema.table`` resolve inside the source
    via ``Catalog.resolve_native``. If the first part of a multi-part name is the name of
    *another* configured source, raise CROSS_SOURCE_DENIED (the call is pinned). If the
    pinned source itself is not queryable by the role (``source_gate`` false), unknown
    and known relations alike raise RELATION_DENIED family errors (never reveal which).

Cross-source call (no ``source``; SQL in DuckDB dialect)
    ``source.table``, ``source.schema.table``, ``source.catalog.schema.table`` pick the
    source by its first part; ``table`` and ``schema.table`` must match exactly one
    visible relation across sources. For every source referenced, ``source_gate`` must
    be true, else CROSS_SOURCE_DENIED (the role may not read that source with SQL).

Always
    Unknown names -> UNKNOWN_RELATION (family RELATION_DENIED) with visible candidates
    and the ``Position`` of the reference; system catalogs (``sqlite_master``,
    ``information_schema``, ``pg_catalog``, ``duckdb_*``) are never catalogued, so they
    are unknown; a quoted string used as a table (a DuckDB replacement scan such as
    ``FROM '/etc/passwd'``) is unknown; semantic relations are not SQL tables in v1.
"""

from __future__ import annotations

from sqlglot import exp

from warded.interfaces import Catalog, SourceGate, Visibility
from warded.ir import BoundQuery

__all__ = ["bind_sql"]


def bind_sql(
    ast: exp.Expr,
    *,
    dialect: str,
    catalog: Catalog,
    pinned_source: str | None,
    visible: Visibility,
    source_gate: SourceGate,
    input_sql: str,
) -> BoundQuery:
    """Resolve every table reference, replace each with a scan reference, and record the
    requested relations (``RequestedObject`` per distinct relation, privilege QUERY).
    Sets ``has_order_by`` and ``user_limit`` from the outermost query."""
    raise NotImplementedError("WP-2: bind_sql")
