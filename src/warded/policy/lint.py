"""Policy linter. Owner: WP-4.

Stable codes (``LintFinding.code``), severity in brackets:

- POLICY_DANGLING_GRANT [error]: a grant's ``path`` matches nothing in the catalog
- POLICY_DANGLING_RULE [error]: a row filter, mask column, tag pattern or ``use`` names
  nothing that exists
- POLICY_RULE_COLUMN_UNKNOWN [error]: a row rule references a column the relation lacks
- POLICY_VIA_CYCLE [error] / POLICY_VIA_CROSS_SOURCE [error]
- POLICY_ROW_RULE_MISSING [error]: a ``required`` relation is queryable by a role with
  no matching row rule
- POLICY_WILDCARD_GRANT [warning]: ``path: '*'`` outside an admin-like role
- POLICY_UNMASKED_TAG [warning]: a role can read a column tagged ``pii`` without a mask
- POLICY_EMPTY_ROLE [warning]: a role with no grants; POLICY_UNUSED_ROLE [info]
- POLICY_VIEW_EXPOSED [warning]: an exposed backend view has no row rule
"""

from __future__ import annotations

from collections.abc import Sequence

from warded.config.loader import LoadedConfig
from warded.contracts import LintFinding
from warded.interfaces import Catalog

__all__ = ["lint_policies"]


def lint_policies(config: LoadedConfig, catalog: Catalog) -> Sequence[LintFinding]:
    raise NotImplementedError("WP-4: lint_policies")
