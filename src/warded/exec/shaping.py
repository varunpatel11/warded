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

import base64
import datetime as dt
import json
import math
import time
import uuid
from collections.abc import Mapping
from decimal import Decimal
from typing import Final

from pydantic import JsonValue

from warded.config.models import LimitsConfig
from warded.context import CallContext
from warded.errors import ErrorCode, WardedError
from warded.interfaces import CursorCodec
from warded.ir import CursorPayload, Plan, RawResult
from warded.results import Annotations, NextStep, PageInfo, QueryResult, ResultColumn
from warded.types import DataType

__all__ = ["shape_result", "to_json_value"]

_EXACT_DIGITS: Final = 15
_PAGE_OVERHEAD_BYTES: Final = 4_096  # columns, page info, annotations, next steps
_REQUEST_PAGE_FIELDS: Final = frozenset({"cursor", "page_size"})
_MAX_NEXT_STEPS: Final = 3


# --------------------------------------------------------------------------- values


def _decimal(value: Decimal) -> tuple[JsonValue, bool]:
    if not value.is_finite():
        return None, True
    normalized = value.normalize()
    digits = len(normalized.as_tuple().digits)
    if digits <= _EXACT_DIGITS:
        as_float = float(normalized)
        if math.isfinite(as_float):
            return as_float, False
    return format(normalized, "f") if abs(normalized.adjusted()) < 40 else str(normalized), False


def _convert(value: object) -> tuple[JsonValue, bool]:
    """``(json value, lost a non-finite number)``."""
    if value is None or isinstance(value, bool | str):
        return value, False
    if isinstance(value, int):
        return value, False
    if isinstance(value, float):
        return (value, False) if math.isfinite(value) else (None, True)
    if isinstance(value, Decimal):
        return _decimal(value)
    if isinstance(value, dt.datetime | dt.date | dt.time):
        return value.isoformat(), False
    if isinstance(value, dt.timedelta):
        return f"PT{value.total_seconds():g}S", False
    if isinstance(value, bytes | bytearray | memoryview):
        return "base64:" + base64.b64encode(bytes(value)).decode("ascii"), False
    if isinstance(value, uuid.UUID):
        return str(value), False
    if isinstance(value, list | tuple | set | frozenset):
        items: list[JsonValue] = []
        lost = False
        for item in value:
            converted, nf = _convert(item)
            items.append(converted)
            lost = lost or nf
        return items, lost
    if isinstance(value, Mapping):
        obj: dict[str, JsonValue] = {}
        lost = False
        for key, item in value.items():
            converted, nf = _convert(item)
            obj[str(key)] = converted
            lost = lost or nf
        return obj, lost
    return str(value), False


def to_json_value(value: object) -> JsonValue:
    """One database value as a JSON value (see the module docstring for the rules)."""
    return _convert(value)[0]


def _json_size(value: JsonValue) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


# --------------------------------------------------------------------------- shaping


def _columns(plan: Plan, raw: RawResult) -> tuple[list[ResultColumn], list[str]]:
    output = plan.output
    if output and len(output) == len(raw.columns):
        return [ResultColumn(name=o.name, type=o.data_type, masked=o.masked) for o in output], []
    # No usable lineage: flag every column masked when any scan was masked (conservative).
    masked_any = any(s.policy.masks for s in plan.governed.scans.values())
    cols = [ResultColumn(name=c.name, type=DataType.OPAQUE, masked=masked_any) for c in raw.columns]
    return cols, ["Column types are unknown for this result; masked flags are conservative."]


def _row_rules(plan: Plan) -> list[str]:
    names: list[str] = []
    for scan_id in sorted(plan.governed.scans):
        for rule in plan.governed.scans[scan_id].policy.row_rules:
            if rule.restricts and rule.name not in names:
                names.append(rule.name)
    return names


def _is_ordered(plan: Plan) -> bool:
    return plan.governed.bound.has_order_by or plan.governed.ast.args.get("order") is not None


def _next_steps(
    tool: str, request: Mapping[str, JsonValue], ctx: CallContext, next_cursor: str | None
) -> list[NextStep]:
    steps: list[NextStep] = []
    if next_cursor is not None:
        steps.append(
            NextStep(
                tool=tool,
                arguments={"cursor": next_cursor, "role": ctx.role},
                why="Fetch the next page of this result.",
            )
        )
    explain: dict[str, JsonValue] | None = None
    if tool == "query_sql" and isinstance(request.get("sql"), str):
        explain = {"sql": request["sql"], "role": ctx.role}
        if isinstance(request.get("source"), str):
            explain["source"] = request["source"]
    elif tool == "query_semantic" and request.get("metrics"):
        semantic = {k: v for k, v in request.items() if k not in _REQUEST_PAGE_FIELDS | {"role"}}
        explain = {"semantic": semantic, "role": ctx.role}
    if explain is not None:
        steps.append(
            NextStep(
                tool="explain_query",
                arguments=explain,
                why="See the generated SQL, row rules and masks behind this answer.",
            )
        )
    return steps[:_MAX_NEXT_STEPS]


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
    page = plan.page
    columns, warnings = _columns(plan, raw)
    warnings = [*plan.warnings, *warnings]
    budget = max(
        1, limits.max_page_bytes - _PAGE_OVERHEAD_BYTES - _json_size([c.name for c in columns])
    )

    rows: list[list[JsonValue]] = []
    used = 2
    shortened = lost_nonfinite = False
    for raw_row in raw.rows:
        row: list[JsonValue] = []
        for value in raw_row:
            converted, lost = _convert(value)
            lost_nonfinite = lost_nonfinite or lost
            row.append(converted)
        size = _json_size(row) + 1
        if size > limits.max_value_bytes:
            for i, value_json in enumerate(row):
                if _json_size(value_json) > limits.max_value_bytes:
                    raise WardedError(
                        ErrorCode.RESULT_TOO_LARGE,
                        f"A value in column {columns[i].name!r} is larger than"
                        f" max_value_bytes ({limits.max_value_bytes}).",
                        details={
                            "column": columns[i].name,
                            "max_value_bytes": limits.max_value_bytes,
                        },
                    )
        if rows and used + size > budget:
            shortened = True
            break
        rows.append(row)
        used += size

    returned = len(rows)
    if returned == 1 and used > budget:
        warnings.append("A single row is larger than max_page_bytes; it is returned alone.")
    has_more = raw.has_more or shortened
    truncated = raw.truncated and not shortened
    next_cursor: str | None = None
    if has_more:
        cursor_request = {k: v for k, v in request.items() if k not in _REQUEST_PAGE_FIELDS}
        next_cursor = codec.encode(
            CursorPayload(
                tool=tool,
                request=cursor_request,
                offset=page.offset + returned,
                page_size=page.page_size,
                subject=ctx.subject,
                role=ctx.role,
                config_version=config_version,
                issued_at=time.time(),
            )
        )
    if shortened:
        warnings.append(
            f"Page shortened to {returned} rows to stay under max_page_bytes;"
            " pass next_cursor for the rest."
        )
    if truncated:
        warnings.append(
            f"The result stopped at max_rows ({page.max_rows}); narrow the query or aggregate."
        )
    if lost_nonfinite:
        warnings.append("NaN or infinite values were returned as null.")

    row_rules = _row_rules(plan)
    annotations = Annotations(
        truncated=truncated,
        truncated_reason="max_rows" if truncated else None,
        max_rows=page.max_rows,
        filtered=bool(row_rules),
        row_rules_applied=row_rules,
        masked_columns=[c.name for c in columns if c.masked],
        cached=raw.cached,
        cache_age_s=raw.cache_age_s if raw.cached else None,
        federated=plan.federated,
        sources=sorted(plan.governed.sources),
        unordered_pagination=(has_more or page.offset > 0) and not _is_ordered(plan),
        warnings=list(dict.fromkeys(warnings)),
    )
    page_info = PageInfo(
        offset=page.offset,
        page_size=page.page_size,
        returned=returned,
        has_more=has_more,
        next_cursor=next_cursor,
        total_rows=None if (has_more or truncated) else page.offset + returned,
    )
    return QueryResult(
        query_id=plan.query_id,
        columns=columns,
        rows=rows,
        page=page_info,
        annotations=annotations,
        next_steps=_next_steps(tool, request, ctx, next_cursor),
    )
