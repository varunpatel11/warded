"""WP-5 test shims for WP-2 functions that may not be built yet.

The planner calls ``warded.sql.render.render``, ``paginate`` and
``warded.sql.dialects.profile``. While WP-2's versions still raise
``NotImplementedError`` these tests substitute minimal stand-ins (plain SQLGlot
generation, LIMIT/OFFSET on the outer query, permissive profiles). Once WP-2 lands the
real functions are used unchanged and the shims step aside.
"""

from __future__ import annotations

import pytest
from sqlglot import exp

import warded.plan.planner as planner_module
from warded.sql import dialects as wp2_dialects
from warded.sql.dialects import DialectProfile


def _wp2_built(fn: object, *args: object, **kwargs: object) -> bool:
    try:
        fn(*args, **kwargs)  # type: ignore[operator]
    except NotImplementedError:
        return False
    return True


def shim_render(ast: exp.Expr, *, dialect: str) -> str:
    return ast.sql(dialect=dialect, comments=False)


def _literal_int(node: object) -> int | None:
    if isinstance(node, exp.Limit | exp.Offset):
        node = node.expression
    if isinstance(node, exp.Literal) and node.is_int:
        return int(node.this)
    return None


def shim_paginate(query: exp.Expr, *, page_size: int, offset: int, max_rows: int) -> exp.Expr:
    assert isinstance(query, exp.Query)
    q = query.copy()
    user_limit = _literal_int(q.args.get("limit"))
    user_offset = _literal_int(q.args.get("offset")) or 0
    n = page_size + 1
    if user_limit is not None:
        n = min(n, user_limit - offset)
    n = max(0, min(n, max_rows + 1 - offset))
    q = q.limit(n, copy=False)
    total_offset = user_offset + offset
    if total_offset:
        q = q.offset(total_offset, copy=False)
    elif q.args.get("offset") is not None:
        q.set("offset", None)
    return q


def shim_profile(dialect: str) -> DialectProfile:
    return DialectProfile(
        name=dialect,
        supports_full_outer_join=dialect != "mysql",
        supports_null_safe_eq=True,
        prepare=lambda e: e.copy(),
    )


@pytest.fixture(autouse=True)
def wp2_shims(monkeypatch: pytest.MonkeyPatch) -> None:
    probe = exp.select("1")
    if not _wp2_built(planner_module.render, probe, dialect="duckdb"):
        monkeypatch.setattr(planner_module, "render", shim_render)
    if not _wp2_built(planner_module.paginate, probe, page_size=1, offset=0, max_rows=1):
        monkeypatch.setattr(planner_module, "paginate", shim_paginate)
    if not _wp2_built(wp2_dialects.profile, "duckdb"):
        monkeypatch.setattr(planner_module, "profile", shim_profile)
