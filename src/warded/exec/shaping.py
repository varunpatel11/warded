"""Turn a ``RawResult`` into the agent-facing ``QueryResult``. Owner: WP-5.

- Values: ``date``/``datetime``/``time`` -> ISO-8601 strings; ``Decimal`` -> float (or
  string when not exactly representable in 15 significant digits); ``bytes`` ->
  ``"base64:<data>"``; ``UUID`` -> str; NaN/inf -> null with a warning.
- Columns: names and types from ``plan.output``; ``masked`` from governance lineage.
- Page: ``has_more`` and a signed ``next_cursor`` (``CursorCodec``) when more rows exist
  within ``max_rows``; ``total_rows`` only on the last page.
- Bytes: if the serialized page exceeds ``limits.max_page_bytes``, shorten it and set
  ``has_more`` with a cursor at the first row left out (never silent).
- Annotations: truncated (+reason, max_rows), filtered and row_rules_applied (rules
  that restrict, from every scan policy), masked_columns, cached/cache_age_s,
  federated, sources, unordered_pagination, warnings.
- next_steps: at most 3, never a call the role would be refused.
"""

from __future__ import annotations

from pydantic import JsonValue

from warded.config.models import LimitsConfig
from warded.context import CallContext
from warded.interfaces import CursorCodec
from warded.ir import Plan, RawResult
from warded.results import QueryResult

__all__ = ["shape_result", "to_json_value"]


def to_json_value(value: object) -> JsonValue:
    raise NotImplementedError("WP-5: to_json_value")


def shape_result(
    raw: RawResult,
    plan: Plan,
    ctx: CallContext,
    *,
    tool: str,
    request: dict[str, JsonValue],
    codec: CursorCodec,
    limits: LimitsConfig,
    config_version: str,
) -> QueryResult:
    raise NotImplementedError("WP-5: shape_result")
