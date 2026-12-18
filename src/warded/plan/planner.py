"""``PlannerImpl``. Owner: WP-5.

Steps (docs/DESIGN.md section 9.2):

0. ``warded.ir.verify_seal(governed)``: fail closed on any change since govern.
1. **Single source.** If every scan reads one source and the dialect profile supports
   every construct used (e.g. FULL OUTER JOIN), inline the governed scans
   (``warded.ir.inline_scans``), paginate the outermost query, render in the source's
   dialect: one ``final`` fragment, no remainder.
2. **Cross-source.** Federation must be enabled and every scanned source must allow it
   (else CROSS_SOURCE_DENIED). Then, in order:
   a. every non-recursive CTE whose scans all come from one source (transitively through
      the CTEs it reads) becomes one fragment, so semantic legs and per-source
      aggregations are pushed down whole;
   b. each remaining scan becomes a fragment ``SELECT <needed columns> FROM (<governed
      scan>) AS a WHERE <conjuncts of the outer WHERE that reference only this scan>``
      (filter and column pushdown; predicates apply to governed output, so they cannot
      widen access);
   c. the remainder is the query with those parts replaced by fragment tables
      (``f1``, ``f2``, ...), paginated, rendered as DuckDB SQL.
   Every cross-source fragment carries ``row_cap = limits.fragment_max_rows``.
3. Warnings: unordered pagination, fragments without pushed filters.

Aggregate pushdown below joins and fusing same-connection fragments are future work.
"""

from __future__ import annotations

from warded.config.models import FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.interfaces import Catalog
from warded.ir import GovernedQuery, PageSpec, Plan

__all__ = ["PlannerImpl"]


class PlannerImpl:
    """Implements ``warded.interfaces.Planner``."""

    def __init__(
        self,
        catalog: Catalog,
        *,
        limits: LimitsConfig,
        federation: FederationConfig,
        source_dialects: dict[str, str],
        source_federation: dict[str, bool],
    ) -> None:
        raise NotImplementedError("WP-5: PlannerImpl")

    def plan(self, governed: GovernedQuery, page: PageSpec, ctx: CallContext) -> Plan:
        raise NotImplementedError("WP-5: PlannerImpl.plan")
