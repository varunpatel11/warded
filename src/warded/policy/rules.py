"""Row-rule compilation and evaluation. Owner: WP-4.

Primitives compile to canonical predicates over the relation's *raw* columns:

==================  ===========================================================
``attribute_equals``  ``col = 'v'`` or ``col IN ('a', 'b')`` from the attribute
``subject_equals``    ``col = '<subject>'``
``group_in``          ``col IN (<groups>)``; no groups -> FALSE
``via``               ``col IN (SELECT parent_col FROM <parent> WHERE <parent rule>)``
                      (same source only; cycles rejected by lint; depth <= 4)
``sql``               parsed canonical predicate; ``:name`` placeholders become literals
``allow_all``         no predicate (does not count as filtering)
``deny_all``          FALSE
``any_of``/``all_of`` OR / AND of children
``use``               the named rule from ``row_rules``
==================  ===========================================================

Values are bound as SQLGlot literals, never by string formatting. A missing attribute
raises ATTRIBUTE_MISSING (fail closed, never bind empty). An empty list attribute
yields FALSE. All row filters of the role matching a relation are AND-ed; if the
relation's row security is ``required`` and none match, raise ROW_POLICY_MISSING.
"""

from __future__ import annotations

from collections.abc import Callable

from sqlglot import exp

from warded.config.models import RowRuleSpec
from warded.context import Principal
from warded.contracts import RowRuleView
from warded.types import Address

__all__ = ["compile_rule", "explain_rule"]

ParentScan = Callable[[Address], exp.Select]
"""Builds the parent's governed key select for ``via`` rules (recursion through the engine)."""


def compile_rule(
    rule: RowRuleSpec, *, principal: Principal, relation: Address, parent_scan: ParentScan
) -> exp.Expr | None:
    """Canonical predicate, or None for allow_all."""
    raise NotImplementedError("WP-4: compile_rule")


def explain_rule(
    rule: RowRuleSpec, *, name: str, principal: Principal, relation: Address
) -> RowRuleView:
    """The rule as a tree with each leaf's bound value and result for this principal."""
    raise NotImplementedError("WP-4: explain_rule")
