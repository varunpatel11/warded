"""WP-1 acceptance on a live Postgres (CI service): read-only even when the guard is
bypassed, and statement timeouts enforced by the backend."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from warded.config.models import LimitsConfig, PostgresSource
from warded.connectors import create_connector
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Connector

pytestmark = [pytest.mark.postgres, pytest.mark.pending("WP-1")]


def _pg(monkeypatch: pytest.MonkeyPatch) -> Connector:
    monkeypatch.setenv("WARDED_PG_URL", os.environ["WARDED_TEST_POSTGRES_URL"])
    source = PostgresSource(type="postgres", name="pg", url_env="WARDED_PG_URL")
    return create_connector(source, project_dir=Path.cwd(), limits=LimitsConfig())


def test_postgres_session_is_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = _pg(monkeypatch)
    assert conn.execute("SELECT 1 AS x", max_rows=1, timeout_s=5).rows == [(1,)]
    with pytest.raises(WardedError) as exc:
        conn.execute("CREATE TABLE should_fail (x int)", max_rows=1, timeout_s=5)
    assert exc.value.code is ErrorCode.SOURCE_ERROR


def test_postgres_statement_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    conn = _pg(monkeypatch)
    with pytest.raises(WardedError) as exc:
        conn.execute(
            "SELECT count(*) FROM generate_series(1, 300000000)", max_rows=1, timeout_s=0.5
        )
    assert exc.value.code is ErrorCode.TIMEOUT
