"""WP-2 acceptance: dialect rendering. Golden strings are checked by executing them on
the embedded engines, which is stricter than comparing text."""

from __future__ import annotations

import sqlite3

import duckdb
import pytest
import sqlglot
from sqlglot import exp

from warded.sql import paginate, render
from warded.sql.dialects import hash_text, profile, truncate_time
from warded.types import TimeGrain

pytestmark = pytest.mark.pending("WP-2")

EXPECTED = {
    TimeGrain.DAY: "2026-05-14",
    TimeGrain.WEEK: "2026-05-11",  # Monday
    TimeGrain.MONTH: "2026-05-01",
    TimeGrain.QUARTER: "2026-04-01",
    TimeGrain.YEAR: "2026-01-01",
}


@pytest.mark.parametrize("grain", list(TimeGrain))
def test_truncate_time_sqlite_and_duckdb(grain: TimeGrain) -> None:
    query = exp.select(truncate_time(exp.Literal.string("2026-05-14"), grain).as_("p"))
    (sqlite_value,) = (
        sqlite3.connect(":memory:").execute(render(query, dialect="sqlite")).fetchone()
    )
    row = duckdb.connect().execute(render(query, dialect="duckdb")).fetchone()
    assert row is not None
    assert str(sqlite_value) == EXPECTED[grain]
    assert str(row[0]) == EXPECTED[grain]


def test_hash_mask_uses_registered_udf_on_sqlite() -> None:
    sql = render(exp.select(hash_text(exp.column("email")).as_("h")).from_("t"), dialect="sqlite")
    assert "warded_sha256" in sql


def test_paginate_keeps_order_and_adds_probe_row() -> None:
    q = sqlglot.parse_one("SELECT id FROM t ORDER BY id DESC")
    sql = render(paginate(q, page_size=100, offset=200, max_rows=1000), dialect="sqlite")
    assert "ORDER BY" in sql and "LIMIT 101" in sql and "OFFSET 200" in sql


def test_paginate_respects_user_limit() -> None:
    q = sqlglot.parse_one("SELECT id FROM t ORDER BY id LIMIT 5")
    sql = render(paginate(q, page_size=100, offset=0, max_rows=1000), dialect="duckdb")
    assert "LIMIT 5" in sql


def test_mysql_has_no_full_outer_join() -> None:
    assert not profile("mysql").supports_full_outer_join
    assert profile("duckdb").supports_full_outer_join
