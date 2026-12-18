"""``ExecutorImpl``. Owner: WP-5.

- Single ``final`` fragment: ``connector.execute(sql, max_rows=page_size, ...)``; the
  connector's probe row sets ``has_more``; ``truncated`` is true when the page ends at
  ``max_rows`` and the probe row exists.
- Cross-source: run fragments in parallel (bounded thread pool), each with
  ``max_rows=row_cap`` (overflow -> FRAGMENT_TOO_LARGE naming the fragment and its
  source), load them into a fresh ``FederationEngine``, run ``remainder_sql``.
- Timeouts: each fragment gets ``min(statement timeout, ctx.remaining_s())``.
- Cache (optional): key ``sha256(source | fragment sql | config version)``; only
  fragment results are cached; identity and authorization are never cached. Different
  roles produce different governed SQL, hence different keys.
"""

from __future__ import annotations

from collections.abc import Mapping

from warded.config.models import FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.interfaces import Connector, ResultCache
from warded.ir import Plan, RawResult

__all__ = ["ExecutorImpl"]


class ExecutorImpl:
    """Implements ``warded.interfaces.Executor``."""

    def __init__(
        self,
        connectors: Mapping[str, Connector],
        *,
        limits: LimitsConfig,
        federation: FederationConfig,
        cache: ResultCache | None = None,
        config_version: str = "",
    ) -> None:
        raise NotImplementedError("WP-5: ExecutorImpl")

    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        raise NotImplementedError("WP-5: ExecutorImpl.execute")
