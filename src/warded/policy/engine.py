"""``PolicyEngineImpl``: admission, scan policies and ``govern``. Owner: WP-4.

``govern(ctx, bound)`` is the one enforcement point (docs/DESIGN.md section 7.5):

1. Admission: every ``bound.requested`` object needs its privilege under the active
   role's most specific grant (RELATION_DENIED / UNKNOWN_* if not discoverable).
   Semantic datasets: the grant's ``columns`` rules apply to the named fields
   (COLUMN_DENIED). SQL mode: also re-check the source gate for every scan source
   (CROSS_SOURCE_DENIED), as defence in depth behind the binder.
2. Scan policies: ``scan_policy(ctx, relation, path=...)`` for every scan, where path is
   "sql" for SQL mode and "semantic" for semantic mode.
3. Qualify: ``warded.sql.qualify_columns`` against the governed schema built from each
   policy's ``visible_columns``; stars expand to visible columns only; explicit denied
   columns raise COLUMN_DENIED.
4. Rewrite: build each scan's governed select ``SELECT <col or mask(col) AS col, ...>
   FROM <backend_name> [WHERE <row predicate>]``. Masks wrap the raw column at the scan,
   so joins, filters, sorts, groups, windows and aggregates all see masked values.
   Policy predicates (row rules, ``via`` sub-selects) read raw columns internally.
5. Lineage: ``warded.sql.column_lineage`` gives each output column's inputs; an output
   is ``masked`` when any input column is masked in its scan policy.
6. Seal with ``warded.ir.seal_governed`` and return the ``GovernedQuery``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from warded.config.loader import LoadedConfig
from warded.context import CallContext, Principal
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    ExplainGrantsRequest,
    GrantExplanation,
    LintFinding,
)
from warded.interfaces import Catalog, PolicyEngine, SemanticRegistry
from warded.ir import BoundQuery, GovernedQuery, ScanPolicy
from warded.types import NamespacePath, Privilege, Relation

__all__ = ["PolicyEngineImpl", "build_policy_engine"]


class PolicyEngineImpl:
    """Implements ``warded.interfaces.PolicyEngine`` over ``policies.yaml``.

    Roles are evaluated one at a time: exactly one role is active per call, so no rule
    ever merges grants, masks or row rules across roles.
    """

    def __init__(self, config: LoadedConfig, catalog: Catalog, registry: SemanticRegistry) -> None:
        raise NotImplementedError("WP-4: PolicyEngineImpl")

    @property
    def version(self) -> str:
        raise NotImplementedError

    def active_role(self, principal: Principal, requested: str | None) -> str:
        raise NotImplementedError("WP-4: active_role")

    def can(self, ctx: CallContext, path: NamespacePath, privilege: Privilege) -> bool:
        raise NotImplementedError("WP-4: can")

    def can_query_source(self, ctx: CallContext, source: str) -> bool:
        raise NotImplementedError("WP-4: can_query_source")

    def scan_policy(
        self, ctx: CallContext, relation: Relation, *, path: Literal["sql", "semantic"]
    ) -> ScanPolicy:
        raise NotImplementedError("WP-4: scan_policy")

    def govern(self, ctx: CallContext, bound: BoundQuery) -> GovernedQuery:
        raise NotImplementedError("WP-4: govern")

    def explain_grants(self, ctx: CallContext, request: ExplainGrantsRequest) -> GrantExplanation:
        raise NotImplementedError("WP-4: explain_grants")

    def audit_grants(self, ctx: CallContext, request: AuditGrantsRequest) -> AuditGrantsResponse:
        raise NotImplementedError("WP-4: audit_grants")

    def lint(self) -> Sequence[LintFinding]:
        raise NotImplementedError("WP-4: lint")


def build_policy_engine(
    config: LoadedConfig, catalog: Catalog, registry: SemanticRegistry
) -> PolicyEngine:
    """Build the engine and fail startup on lint *errors* (warnings are logged)."""
    raise NotImplementedError("WP-4: build_policy_engine")
