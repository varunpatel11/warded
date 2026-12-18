"""Compile semantic queries into bound canonical SQL. Owner: WP-3.

Algorithm (docs/DESIGN.md section 8):

1. Resolve metrics by name among visible metrics (``model.metric`` qualifies). All
   metrics must belong to one model; dimensions and filter fields resolve inside it as
   ``dataset.field``. Expand ratio/derived metrics to their simple inputs.
2. Group simple metrics into *legs* by base dataset (the dataset of their measure).
3. For each leg, find join paths from the base dataset to every dataset a dimension,
   filter, measure expression or metric filter needs: breadth-first over relationships,
   following ManyToOne/OneToOne only (OneToMany -> FANOUT_RISK; none -> NO_JOIN_PATH;
   two shortest paths -> AMBIGUOUS_JOIN_PATH). Joins are LEFT JOINs.
4. Each leg is ``SELECT <dims>, <aggregates> FROM <scan refs> ... WHERE <filters and
   metric filters> GROUP BY <dims>``. Time dimensions are truncated with
   ``warded.sql.dialects.truncate_time`` when ``time_grain`` is set (INVALID_GRAIN if no
   time dimension is requested or the grain is not allowed for it).
5. One leg: compute ratio/derived metrics in the same SELECT. Several legs: one CTE per
   leg, then FULL OUTER JOIN the legs on all dimension columns with null-safe equality,
   ``COALESCE(x, 0)`` for additive measures (NULL otherwise), and compute ratio/derived
   metrics on top. Ratios render ``CAST(n AS DOUBLE) / NULLIF(d, 0)``.
6. ORDER BY as requested (default: dimensions ascending), then the user ``limit``.
   Output columns are named as requested: ``revenue``, ``customers.region``,
   ``orders.order_date__month`` for a truncated time dimension.

Every physical relation becomes a scan reference, one per use, so the policy engine
governs each. The compiler never checks grants.
"""

from __future__ import annotations

from warded.contracts import SemanticQuerySpec
from warded.interfaces import Catalog, SemanticRegistry, Visibility
from warded.ir import BoundQuery

__all__ = ["SemanticCompilerImpl"]


class SemanticCompilerImpl:
    """Implements ``warded.interfaces.SemanticCompiler``."""

    def __init__(self, registry: SemanticRegistry, catalog: Catalog) -> None:
        raise NotImplementedError("WP-3: SemanticCompilerImpl")

    def compile(self, query: SemanticQuerySpec, *, visible: Visibility) -> BoundQuery:
        raise NotImplementedError("WP-3: SemanticCompilerImpl.compile")
