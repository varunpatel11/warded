"""Regressions for the second security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 5."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from warded.audit.sinks import MemorySink
from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.service import Warded
from warded.types import Surface

Make = Callable[..., tuple[Warded, MemorySink]]


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


@pytest.fixture
def app(make_app: Make) -> Warded:
    return make_app()[0]


def _error(app: Warded, who: str, sql: str, source: str | None = None) -> WardedError:
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source))
    return exc.value


def _rows(app: Warded, who: str, sql: str, source: str | None = None) -> list[list[object]]:
    return app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source, page_size=1000)).rows


# =========================================================================== M1


@pytest.mark.parametrize(
    ("who", "source", "sql"),
    [
        (
            "mo",
            "marketing",
            "WITH t AS (SELECT repeat('x', 1000000) AS s) SELECT length(repeat(s, 50)) AS n FROM t",
        ),
        (
            "mo",
            "marketing",
            "SELECT length(repeat(s, 50)) AS n FROM (SELECT repeat('x', 1000000) AS s) AS t",
        ),
        (
            "mo",
            "marketing",
            "WITH RECURSIVE r(s, n) AS (SELECT 'x', 0 UNION ALL SELECT s || s, n + 1 FROM r"
            " WHERE n < 40) SELECT max(length(s)) FROM r",
        ),
        (
            "ana",
            None,
            "SELECT length(s) FROM (SELECT replace(s, 'x', 'yyyyyyyyyy') s"
            " FROM (SELECT repeat('x', 1000000) s))",
        ),
        ("mo", "marketing", "SELECT length(repeat(name, 1000000)) AS n FROM campaigns"),
    ],
)
def test_m1_values_built_in_any_scope_are_bounded(
    make_app: Make, who: str, source: str | None, sql: str
) -> None:
    app, sink = make_app()
    error = _error(app, who, sql, source)
    assert error.code is ErrorCode.LIMIT_EXCEEDED
    (event,) = sink.events
    assert event.outcome == "error" and event.error_code is ErrorCode.LIMIT_EXCEEDED
    assert not event.fragments  # refused by the guard: nothing ran


def test_m1_ordinary_builders_and_recursion_still_run(app: Warded) -> None:
    rows = _rows(
        app,
        "mo",
        "WITH t AS (SELECT repeat('-', 3) AS rule) SELECT rule || ' ' || name AS line"
        " FROM t, campaigns ORDER BY campaigns.id LIMIT 1",
        "marketing",
    )
    assert str(rows[0][0]).startswith("--- ")
    counted = _rows(
        app,
        "mo",
        "WITH RECURSIVE r(n, s) AS (SELECT 1, 'a' UNION ALL SELECT n + 1, left(s || 'a', 3)"
        " FROM r WHERE n < 5) SELECT max(n) AS n, max(length(s)) AS l FROM r",
        "marketing",
    )
    assert counted == [[5, 3]]
