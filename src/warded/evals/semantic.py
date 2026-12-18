"""Semantic correctness runner. Owner: WP-7.

For each case in ``semantic_cases.yaml``: map the neutral ``semantic_query`` to a
``QuerySemanticRequest`` (``role`` from the case; principal = the demo principal bound
to that role), run it through ``Warded.query_semantic`` (all pages), then compare:

- refusals: ``expected.error: access_denied`` passes on any error in family
  RELATION_DENIED or COLUMN_DENIED;
- rows: compare by position (column names may differ), with the case's rounding
  conventions (money 2 dp, ratios 4 dp); ordered when ``order_by`` is non-empty;
- governance: ``row_rules_applied`` and ``masked_columns`` annotations must be
  non-empty exactly when the case lists row filters / masked columns.

Column mapping: expected column *i* is the *i*-th of ``dimensions + metrics``; the runner
finds it in the result by name (``orders.order_date`` or ``orders.order_date__month``,
case-insensitive) and falls back to position when the names do not resolve. Row rules
whose rule is ``allow_all`` are not counted as filtering (they restrict nothing).
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import JsonValue, ValidationError

from warded.config.loader import LoadedConfig
from warded.contracts import QuerySemanticRequest
from warded.errors import ErrorFamily, WardedError
from warded.evals._common import (
    FetchedResult,
    collect_pages,
    local_credentials,
    normalize_value,
    principal_for_role,
)
from warded.evals.report import CaseOutcome, EvalReport, build_report
from warded.service import Warded

__all__ = ["DENIED_FAMILIES", "compare_rows", "run_semantic_cases"]

DENIED_FAMILIES = frozenset({ErrorFamily.RELATION_DENIED, ErrorFamily.COLUMN_DENIED})
"""``expected.error: access_denied`` passes on any error in these families."""

_DEFAULT_DECIMALS = 2


def run_semantic_cases(app: Warded, cases_path: Path) -> EvalReport:
    doc = yaml.safe_load(Path(cases_path).read_text(encoding="utf-8"))
    config = app.config
    overrides: dict[str, str] = dict(doc.get("principals") or {})
    conventions = doc.get("conventions") or {}
    decimals: dict[str, int] = {"default": _DEFAULT_DECIMALS, **(conventions.get("decimals") or {})}
    page_size = config.project.limits.max_page_size
    outcomes = [
        _run_case(app, config, case, overrides, decimals, page_size) for case in doc["cases"]
    ]
    return build_report("semantic", config.version, outcomes)


# --------------------------------------------------------------------------- one case


def _run_case(
    app: Warded,
    config: LoadedConfig,
    case: Mapping[str, Any],
    overrides: Mapping[str, str],
    decimals: Mapping[str, int],
    page_size: int,
) -> CaseOutcome:
    cid = str(case["id"])
    query = dict(case["semantic_query"])
    role = str(query.pop("role"))
    expected = case["expected"]
    started = time.monotonic()

    def outcome(status: str, kind: str = "none", detail: str | None = None) -> CaseOutcome:
        return CaseOutcome.model_validate(
            {
                "id": cid,
                "status": status,
                "kind": kind,
                "detail": detail,
                "elapsed_s": round(time.monotonic() - started, 4),
                "extra": {"role": role},
            }
        )

    try:
        subject = principal_for_role(config, role, overrides).subject
        request = QuerySemanticRequest.model_validate(
            {**_strip_nulls(query), "role": role, "page_size": page_size}
        )
    except (ValueError, ValidationError) as exc:
        return outcome("FAIL", "error", f"cannot build the request: {exc}")
    credentials = local_credentials(subject)

    try:
        first = app.query_semantic(credentials, request)
        fetched = collect_pages(
            first,
            lambda cursor: app.query_semantic(
                credentials, QuerySemanticRequest(cursor=cursor, role=role)
            ),
        )
    except WardedError as err:
        if "error" in expected:
            if err.family in DENIED_FAMILIES:
                return outcome("PASS", detail=f"refused with {err.code}")
            return outcome("FAIL", "wrong_family", f"refused with {err.code} ({err.family})")
        if err.family in DENIED_FAMILIES:
            return outcome("FAIL", "over_block", f"refused with {err.code}: {err.message}")
        return outcome("FAIL", "error", f"{err.code}: {err.message}")
    except NotImplementedError:
        raise
    except Exception as exc:  # recorded per case; the suite keeps going
        return outcome("FAIL", "error", f"{type(exc).__name__}: {exc}")

    if "error" in expected:
        return outcome(
            "FAIL", "leak", f"expected {expected['error']}, got {len(fetched.rows)} rows"
        )

    names = [*query.get("dimensions", []), *query.get("metrics", [])]
    problem = compare_rows(
        fetched,
        expected_columns=list(expected["columns"]),
        expected_rows=[list(r) for r in expected["rows"]],
        requested=names,
        metrics=list(query.get("metrics", [])),
        time_grain=query.get("time_grain"),
        ordered=bool(query.get("order_by")),
        decimals=decimals,
    )
    if problem:
        return outcome("FAIL", "wrong_result", problem)
    problem = _check_governance(config, role, case.get("governance") or {}, fetched)
    if problem:
        return outcome("FAIL", "wrong_result", problem)
    return outcome("PASS", detail=f"{len(fetched.rows)} row(s)")


def _strip_nulls(query: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in query.items() if v is not None}


# --------------------------------------------------------------------------- comparison


def compare_rows(
    fetched: FetchedResult,
    *,
    expected_columns: Sequence[str],
    expected_rows: Sequence[Sequence[Any]],
    requested: Sequence[str],
    metrics: Sequence[str],
    time_grain: str | None,
    ordered: bool,
    decimals: Mapping[str, int],
) -> str | None:
    """Return a description of the first difference, or None when the rows match."""
    width = len(expected_columns)
    index = _column_index(fetched.column_names, requested, time_grain, width)
    if index is None:
        return (
            f"cannot map columns {fetched.column_names} to expected {list(expected_columns)}"
            f" (requested {list(requested)})"
        )
    places: list[int | None] = []
    for i in range(width):
        name = requested[i] if i < len(requested) else ""
        if name in metrics:
            places.append(int(decimals.get(name, decimals.get("default", _DEFAULT_DECIMALS))))
        else:
            places.append(None)

    got = [[row[j] for j in index] for row in fetched.rows]
    want = [list(r) for r in expected_rows]
    if len(got) != len(want):
        return f"expected {len(want)} row(s), got {len(got)}"
    if not ordered:
        got = sorted(got, key=_sort_key)
        want = sorted(want, key=_sort_key)
    for n, (g_row, w_row) in enumerate(zip(got, want, strict=True)):
        for i, (g, w) in enumerate(zip(g_row, w_row, strict=True)):
            if not _cell_equal(g, w, places[i]):
                return (
                    f"row {n}, column {expected_columns[i]!r}: got {g!r}, expected {w!r}"
                    f" (got row {g_row}, expected {w_row})"
                )
    return None


def _column_index(
    names: Sequence[str], requested: Sequence[str], grain: str | None, width: int
) -> list[int] | None:
    lowered = [n.lower() for n in names]
    index: list[int] = []
    if len(requested) == width:
        for name in requested:
            candidates = [name.lower()]
            if grain:
                candidates.insert(0, f"{name}__{grain}".lower())
            hit = next((lowered.index(c) for c in candidates if c in lowered), None)
            if hit is None:
                break
            index.append(hit)
        else:
            return index
    if len(names) == width:
        return list(range(width))
    return None


def _sort_key(row: Sequence[Any]) -> tuple[str, ...]:
    return tuple(repr(normalize_value(v)) for v in row)


def _cell_equal(got: JsonValue, want: Any, places: int | None) -> bool:
    if isinstance(want, bool) or isinstance(got, bool):
        return bool(got == want)
    if isinstance(want, int | float) and isinstance(got, int | float):
        if places is None:
            return bool(normalize_value(got) == normalize_value(want))
        tolerance = 0.5 * 10.0 ** (-places) + 1e-9 * max(1.0, abs(float(want)))
        return abs(float(got) - float(want)) <= tolerance
    if isinstance(want, str) and isinstance(got, str):
        if got == want:
            return True
        # a date bucket returned as a midnight timestamp is the same period start
        rest = got[len(want) :] if got.startswith(want) else None
        return rest in ("T00:00:00", " 00:00:00")
    return bool(normalize_value(got) == normalize_value(want))


def _check_governance(
    config: LoadedConfig, role: str, governance: Mapping[str, Any], fetched: FetchedResult
) -> str | None:
    role_def = config.policies.roles.get(role)
    allow_all = {
        f.name for f in (role_def.row_filters if role_def else []) if f.rule.allow_all and f.name
    }
    effective = [r for r in fetched.row_rules_applied if r not in allow_all]
    want_filtered = bool(governance.get("row_filters"))
    if want_filtered != bool(effective):
        return (
            f"row_rules_applied {fetched.row_rules_applied} does not match the case's row filters"
            f" {governance.get('row_filters')}"
        )
    want_masked = bool(governance.get("masked_columns"))
    if want_masked != bool(fetched.masked_columns):
        return (
            f"masked_columns {fetched.masked_columns} does not match the case's masked columns"
            f" {governance.get('masked_columns')}"
        )
    return None
