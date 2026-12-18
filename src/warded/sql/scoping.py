"""CTE scoping shared by the binder, the policy engine and the planner. Owner: WP-2.

Binding decides, for every one-part table reference, whether it names a CTE or a
physical relation. Backends disagree about recursive CTEs, and a disagreement used to
let a physical table reach a backend ungoverned: inside ``WITH RECURSIVE``, DuckDB reads
a CTE's own name as the CTE only in the *recursive term* (the right operand of the
body's top-level UNION); everywhere else in that body (a body that is not a UNION, the
anchor of one) the name is the base table.

Two rules close that class of bug:

1. ``cte_definition`` follows the DuckDB rule above, so a self-reference outside the
   recursive term binds to the physical relation (and is governed like any scan).
2. The binder renames every CTE definition, and every reference it resolved to one, to
   a reserved name (``reserved_cte_name``). Callers cannot write ``__warded`` names (the
   guard refuses them) and the catalog never lists them, so if a backend scopes a name
   differently from the binder it fails on an unknown table instead of reading data.

``unbound_tables`` is the independent check that govern and the planner run: every
table must be a scan reference, or a CTE source *in its own scope* according to
SQLGlot's scope analysis. Anything else fails closed.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

from sqlglot import exp
from sqlglot.optimizer.scope import traverse_scope

__all__ = [
    "RESERVED_CTE_PREFIX",
    "cte_definition",
    "is_reserved_cte",
    "reserved_cte_name",
    "unbound_tables",
]

RESERVED_CTE_PREFIX: Final = "__wardedcte_"
"""Prefix of the names the binder gives CTEs. Not a scan prefix (``__warded_``)."""


def reserved_cte_name(n: int) -> str:
    """The reserved name of the ``n``-th CTE of a bound query."""
    return f"{RESERVED_CTE_PREFIX}{n}"


def is_reserved_cte(name: str) -> bool:
    return name.startswith(RESERVED_CTE_PREFIX)


def _with_of(node: exp.Expr) -> exp.With | None:
    found = node.args.get("with_")
    return found if isinstance(found, exp.With) else None


def _in_recursive_term(cte: exp.CTE, on_path: set[int]) -> bool:
    """True when the reference lies in the right operand of the body's top-level UNION."""
    body = cte.this
    if not isinstance(body, exp.Union):  # UNION and UNION ALL; INTERSECT/EXCEPT do not recurse
        return False
    return id(body.expression) in on_path


def cte_definition(table: exp.Table, *, normalize: Callable[[exp.Expr], str]) -> exp.CTE | None:
    """The CTE a table reference names, or ``None`` when it names a physical relation.

    Lexical scoping: walk outwards from the reference through every enclosing ``WITH``.
    Inside the body of CTE number ``i`` only CTEs ``0..i-1`` are visible, plus CTE ``i``
    itself when the list is ``RECURSIVE`` and the reference lies in the recursive term.
    In a ``WITH``'s main query every CTE of the list is visible. Names compare with
    ``normalize`` (the dialect's identifier rules)."""
    if table.args.get("db") or table.args.get("catalog"):
        return None
    if not isinstance(table.this, exp.Identifier):
        return None
    name = normalize(table.this)
    on_path: set[int] = {id(table)}
    node = table.parent
    while node is not None:
        with_ = _with_of(node)
        if with_ is not None:
            ctes = [c for c in with_.expressions if isinstance(c, exp.CTE)]
            index = next((i for i, c in enumerate(ctes) if id(c) in on_path), None)
            if index is None:
                visible = ctes
            else:
                visible = ctes[:index]
                own = ctes[index]
                if (
                    with_.args.get("recursive")
                    and _alias_name(own, normalize) == name
                    and _in_recursive_term(own, on_path)
                ):
                    return own
            for cte in reversed(visible):
                if _alias_name(cte, normalize) == name:
                    return cte
        on_path.add(id(node))
        node = node.parent
    return None


def _alias_name(cte: exp.CTE, normalize: Callable[[exp.Expr], str]) -> str | None:
    alias = cte.args.get("alias")
    if isinstance(alias, exp.TableAlias) and isinstance(alias.this, exp.Identifier):
        return normalize(alias.this)
    return None


def unbound_tables(ast: exp.Expr, *, is_scan: Callable[[exp.Table], bool]) -> list[exp.Table]:
    """Tables of ``ast`` that are neither scan references nor CTE sources in their own
    scope, according to SQLGlot's scope analysis (independent of the binder's rules).
    When the scopes cannot be built, every non-scan table counts as unbound."""
    tables = [t for t in ast.find_all(exp.Table) if not is_scan(t)]
    if not tables:
        return []
    try:
        scopes = list(traverse_scope(ast))
    except Exception:  # cannot analyse it: nothing but scan references may pass
        return tables
    as_cte: set[int] = set()
    for scope in scopes:
        for node, source in scope.selected_sources.values():
            if isinstance(node, exp.Table) and not isinstance(source, exp.Table):
                as_cte.add(id(node))  # resolved to a CTE (a Scope) in this scope
    return [t for t in tables if id(t) not in as_cte]
