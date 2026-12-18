"""explain_grants and audit_grants. Owner: WP-4.

explain_grants answers in the caller's terms (``Verdict``): allowed, allowed_filtered,
no_rows, discover_only, denied, not_configured, row_rule_missing, attribute_missing.
It never names objects the caller cannot discover; ``roles_that_allow`` is filled only
for callers holding ``audit`` or ``explain_any``. Explaining another principal needs
``explain_any`` and is audited with ``on_behalf_of``.

audit_grants (needs ``audit``) lists, per role and grant under a path, the privileges,
principals, excluded and masked columns, row rules, and risk flags: wildcard_grant,
allow_all_rows, unmasked_tagged_column, restricted_tag_allowed, no_row_rule,
view_exposed. It appends the lint findings for that path.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from warded.context import CallContext
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    ExplainGrantsRequest,
    GrantExplanation,
)

if TYPE_CHECKING:
    from warded.policy.engine import PolicyEngineImpl

__all__ = ["audit_grants", "explain_grants"]


def explain_grants(
    engine: PolicyEngineImpl, ctx: CallContext, request: ExplainGrantsRequest
) -> GrantExplanation:
    raise NotImplementedError("WP-4: explain_grants")


def audit_grants(
    engine: PolicyEngineImpl, ctx: CallContext, request: AuditGrantsRequest
) -> AuditGrantsResponse:
    raise NotImplementedError("WP-4: audit_grants")
