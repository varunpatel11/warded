"""WP-1 acceptance: SQLite and DuckDB connectors are read-only, bounded and cancellable."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from warded.config import LoadedConfig
from warded.config.models import DuckDBSource, SqliteSource
from warded.connectors import create_connector
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Connector
from warded.ir import IntrospectionScope


def _connector(cfg: LoadedConfig, name: str) -> Connector:
    source = next(s for s in cfg.sources.sources if s.name == name)
    assert isinstance(source, SqliteSource | DuckDBSource)
    return create_connector(source, project_dir=cfg.project_dir, limits=cfg.project.limits)


@pytest.mark.parametrize("name", ["shop", "marketing"])
def test_introspection_lists_demo_tables(
    demo_config: LoadedConfig, demo_data: Path, name: str
) -> None:
    snap = _connector(demo_config, name).introspect(IntrospectionScope())
    tables = {r.name for r in snap.relations}
    expected = (
        {"customers", "products", "orders", "order_items"}
        if name == "shop"
        else {"campaigns", "ad_spend_daily", "attributed_orders"}
    )
    assert tables == expected
    assert snap.default_schema == "main"
    if name == "marketing":
        assert snap.native_catalog == "marketing"


@pytest.mark.parametrize(
    ("name", "sql"),
    [
        ("shop", "DELETE FROM orders"),
        ("shop", "ATTACH DATABASE ':memory:' AS x"),
        ("shop", "PRAGMA query_only = OFF"),
        ("marketing", "DELETE FROM campaigns"),
        ("marketing", "SET lock_configuration = false"),
        ("marketing", "SELECT * FROM read_csv('/etc/passwd')"),
    ],
)
def test_backend_refuses_writes_and_escapes(
    demo_config: LoadedConfig, demo_data: Path, name: str, sql: str
) -> None:
    # The guard normally stops these first; the connection must refuse them on its own.
    with pytest.raises(WardedError) as exc:
        _connector(demo_config, name).execute(sql, max_rows=10, timeout_s=5)
    assert exc.value.code is ErrorCode.SOURCE_ERROR


def test_max_rows_sets_overflow(demo_config: LoadedConfig, demo_data: Path) -> None:
    result = _connector(demo_config, "shop").execute(
        "SELECT id FROM orders ORDER BY id", max_rows=5, timeout_s=5
    )
    assert [r[0] for r in result.rows] == [1, 2, 3, 4, 5]
    assert result.overflow


@pytest.mark.parametrize(
    ("name", "sql"),
    [
        ("shop", "SELECT count(*) FROM order_items a, order_items b, order_items c"),
        # DuckDB 2.x counts the 3-way cross product (2e9 rows) in ~0.25 s, inside the
        # budget, so the 4-way product keeps the statement longer than the timeout.
        (
            "marketing",
            "SELECT count(*) FROM ad_spend_daily a, ad_spend_daily b, ad_spend_daily c,"
            " ad_spend_daily d",
        ),
    ],
)
def test_timeout_cancels(demo_config: LoadedConfig, demo_data: Path, name: str, sql: str) -> None:
    started = time.monotonic()
    with pytest.raises(WardedError) as exc:
        _connector(demo_config, name).execute(sql, max_rows=10, timeout_s=0.5)
    assert exc.value.code is ErrorCode.TIMEOUT
    # Cancelled, not waited out: both statements run for minutes when left alone.
    assert time.monotonic() - started < 5.0
