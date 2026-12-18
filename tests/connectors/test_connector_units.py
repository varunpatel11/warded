"""WP-1 unit tests: connector helpers, extra hardening checks and networked-connector
configuration (no server needed)."""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path

import pytest

from support.demo_catalog import demo_relations
from warded.config import LoadedConfig
from warded.config.models import (
    BigQuerySource,
    DatabricksSource,
    DuckDBSource,
    LimitsConfig,
    MySQLSource,
    PostgresSource,
    SnowflakeSource,
    SqliteSource,
)
from warded.connectors import create_connector
from warded.connectors.base import (
    Watchdog,
    classify_backend_error,
    fetch_bounded,
    first_line,
    native_to_data_type,
    scope_allows,
)
from warded.connectors.sqlalchemy_conn import SqlAlchemyConnector, build_url, hardening_for
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Connector
from warded.ir import IntrospectionScope
from warded.types import DataType, RelationKind, SourceType


def _connector(cfg: LoadedConfig, name: str) -> Connector:
    source = next(s for s in cfg.sources.sources if s.name == name)
    assert isinstance(source, SqliteSource | DuckDBSource)
    return create_connector(source, project_dir=cfg.project_dir, limits=cfg.project.limits)


# --------------------------------------------------------------------------- helpers


@pytest.mark.parametrize(
    ("native", "dialect", "expected"),
    [
        ("INTEGER", "sqlite", DataType.INTEGER),
        ("TEXT", "sqlite", DataType.STRING),
        ("REAL", "sqlite", DataType.FLOAT),
        ("", "sqlite", DataType.OPAQUE),
        ("DATE", "sqlite", DataType.STRING),
        ("NUMERIC(10,2)", "sqlite", DataType.DECIMAL),
        ("DECIMAL(12,2)", "duckdb", DataType.DECIMAL),
        ("BIGINT", "duckdb", DataType.INTEGER),
        ("TIMESTAMP", "duckdb", DataType.DATETIME),
        ("TIMESTAMP WITH TIME ZONE", "duckdb", DataType.DATETIME_TZ),
        ("DATE", "duckdb", DataType.DATE),
        ("VARCHAR", "duckdb", DataType.STRING),
        ("INTEGER[]", "duckdb", DataType.OPAQUE),
        ("STRUCT(a INTEGER)", "duckdb", DataType.OPAQUE),
        ("character varying(20)", "postgres", DataType.STRING),
        ("double precision", "postgres", DataType.FLOAT),
        ("timestamp without time zone", "postgres", DataType.DATETIME),
        ("TIME WITH TIME ZONE", "postgres", DataType.TIME),
        ("jsonb", "postgres", DataType.OPAQUE),
        ("TINYINT(1)", "mysql", DataType.BOOLEAN),
        ("INT UNSIGNED", "mysql", DataType.INTEGER),
        ("NUMBER(38,0)", "snowflake", DataType.INTEGER),
        ("NUMBER(10,2)", "snowflake", DataType.DECIMAL),
        ("TIMESTAMP", "bigquery", DataType.DATETIME_TZ),
        ("BOOLEAN", "databricks", DataType.BOOLEAN),
    ],
)
def test_native_to_data_type(native: str, dialect: str, expected: DataType) -> None:
    assert native_to_data_type(native, dialect=dialect) is expected


def test_fetch_bounded_never_reads_past_the_probe_row() -> None:
    data = [(i,) for i in range(100)]
    asked: list[int] = []

    def fetchmany(n: int) -> list[tuple[object, ...]]:
        asked.append(n)
        chunk = data[: min(n, len(data))]
        del data[: len(chunk)]
        return chunk

    rows, overflow = fetch_bounded(fetchmany, max_rows=7, batch=3)
    assert rows == [(i,) for i in range(7)]
    assert overflow
    assert sum(asked) == 8  # max_rows + 1 probe row, never more

    rows, overflow = fetch_bounded(lambda n: [], max_rows=5)
    assert (rows, overflow) == ([], False)


def test_scope_allows_applies_schema_include_exclude() -> None:
    scope = IntrospectionScope(schemas=("public",), include=("*",), exclude=("public.tmp_*",))
    assert scope_allows(scope, "public", "orders")
    assert not scope_allows(scope, "public", "tmp_orders")
    assert not scope_allows(scope, "sales", "orders")
    assert not scope_allows(IntrospectionScope(include=("main.o*",)), "main", "customers")


@pytest.mark.parametrize(
    ("message", "code"),
    [
        ("interrupted", ErrorCode.TIMEOUT),
        ("canceling statement due to statement timeout", ErrorCode.TIMEOUT),
        ("Out of Memory Error: failed to allocate", ErrorCode.RESULT_TOO_LARGE),
        ("string or blob too big", ErrorCode.RESULT_TOO_LARGE),
        ("could not connect to server: Connection refused", ErrorCode.SOURCE_UNAVAILABLE),
        ("unable to open database file", ErrorCode.SOURCE_UNAVAILABLE),
        ("no such column: timeout_s", ErrorCode.SOURCE_ERROR),
        ("not authorized", ErrorCode.SOURCE_ERROR),
    ],
)
def test_classify_backend_error(message: str, code: ErrorCode) -> None:
    err = classify_backend_error(RuntimeError(message), source="s", dialect="sqlite")
    assert err.code is code
    assert "s" in err.message


def test_backend_messages_never_carry_urls_or_secrets() -> None:
    raw = (
        'connection to "postgresql://bob:hunter2@db:5432/x" failed password=hunter2\n'
        "second line with detail"
    )
    err = classify_backend_error(RuntimeError(raw), source="pg", dialect="postgres")
    assert "hunter2" not in err.message
    assert "second line" not in err.message
    assert first_line("\n\n  only this  \nnot this") == "only this"


def test_watchdog_fires_once_and_never_after_exit() -> None:
    calls: list[float] = []
    with Watchdog(0.05, cancel=lambda: calls.append(time.monotonic())) as wd:
        time.sleep(0.2)
    assert wd.fired and len(calls) == 1

    calls.clear()
    with Watchdog(0.2, cancel=lambda: calls.append(1.0)) as wd:
        pass
    time.sleep(0.3)
    assert not wd.fired and calls == []


def test_watchdog_swallows_cancel_errors() -> None:
    def boom() -> None:
        raise RuntimeError("cancel failed")

    with Watchdog(0.01, cancel=boom) as wd:
        time.sleep(0.1)
    assert wd.fired


# --------------------------------------------------------------------------- embedded


@pytest.mark.parametrize("name", ["shop", "marketing"])
def test_introspection_matches_reference_relations(
    demo_config: LoadedConfig, demo_data: Path, name: str
) -> None:
    snap = _connector(demo_config, name).introspect(IntrospectionScope())
    got = {
        r.name: [(c.name, c.data_type, c.native_type) for c in r.columns] for r in snap.relations
    }
    want = {
        r.address.relation: [(c.name, c.data_type, c.native_type) for c in r.columns]
        for r in demo_relations()
        if r.address.source == name
    }
    assert got == want
    assert all(r.kind is RelationKind.TABLE and r.schema == "main" for r in snap.relations)


def test_introspection_respects_scope(demo_config: LoadedConfig, demo_data: Path) -> None:
    conn = _connector(demo_config, "shop")
    snap = conn.introspect(IntrospectionScope(exclude=("main.order*",)))
    assert {r.name for r in snap.relations} == {"customers", "products"}
    snap = conn.introspect(IntrospectionScope(max_relations=2))
    assert len(snap.relations) == 2 and snap.truncated


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT name FROM sqlite_master",
        "BEGIN",
        "VACUUM INTO '/tmp/warded-copy.sqlite'",
        "SELECT load_extension('x')",
        "SELECT 1; SELECT 2",
    ],
)
def test_sqlite_refuses_system_tables_and_side_effects(
    demo_config: LoadedConfig, demo_data: Path, sql: str
) -> None:
    with pytest.raises(WardedError) as exc:
        _connector(demo_config, "shop").execute(sql, max_rows=10, timeout_s=5)
    assert exc.value.code is ErrorCode.SOURCE_ERROR


def test_sqlite_allows_reads_functions_and_recursion(
    demo_config: LoadedConfig, demo_data: Path
) -> None:
    conn = _connector(demo_config, "shop")
    res = conn.execute(
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
        "SELECT n, date('2025-01-01', 'weekday 1'), warded_sha256('abc') FROM r",
        max_rows=10,
        timeout_s=5,
    )
    assert res.columns[0].name == "n"
    assert [r[0] for r in res.rows] == [1, 2, 3]
    assert res.rows[0][1] == "2025-01-06"
    assert res.rows[0][2] == hashlib.sha256(b"abc").hexdigest()
    assert not res.overflow


def test_connector_is_reusable_after_errors_and_timeouts(
    demo_config: LoadedConfig, demo_data: Path
) -> None:
    for name, heavy in (
        ("shop", "SELECT count(*) FROM order_items a, order_items b, order_items c"),
        (
            "marketing",
            "SELECT count(*) FROM ad_spend_daily a, ad_spend_daily b, ad_spend_daily c,"
            " ad_spend_daily d",
        ),
    ):
        conn = _connector(demo_config, name)
        with pytest.raises(WardedError):
            conn.execute(heavy, max_rows=1, timeout_s=0.2)
        with pytest.raises(WardedError):
            conn.execute("SELECT * FROM no_such_table", max_rows=1, timeout_s=5)
        assert conn.execute("SELECT 1 AS x", max_rows=1, timeout_s=5).rows == [(1,)]
        conn.ping()
        conn.close()
        with pytest.raises(WardedError) as exc:
            conn.execute("SELECT 1", max_rows=1, timeout_s=5)
        assert exc.value.code is ErrorCode.SOURCE_UNAVAILABLE


def test_concurrent_statements_do_not_share_connections(
    demo_config: LoadedConfig, demo_data: Path
) -> None:
    errors: list[BaseException] = []
    for name, sql in (
        ("shop", "SELECT count(*) FROM orders"),
        ("marketing", "SELECT count(*) FROM campaigns"),
    ):
        conn = _connector(demo_config, name)

        def work(c: Connector = conn, q: str = sql) -> None:
            try:
                for _ in range(20):
                    assert c.execute(q, max_rows=1, timeout_s=5).rows[0][0] > 0
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        conn.close()
    assert errors == []


def test_duckdb_reports_native_column_types(demo_config: LoadedConfig, demo_data: Path) -> None:
    res = _connector(demo_config, "marketing").execute(
        "SELECT campaign_id, spend_usd FROM ad_spend_daily ORDER BY 1, 2", max_rows=3, timeout_s=5
    )
    assert [(c.name, c.native_type) for c in res.columns] == [
        ("campaign_id", "INTEGER"),
        ("spend_usd", "DECIMAL(12,2)"),
    ]
    assert len(res.rows) == 3 and res.overflow


def test_missing_database_files_are_unavailable(tmp_path: Path) -> None:
    limits = LimitsConfig()
    for source in (
        SqliteSource(type="sqlite", name="gone", path="missing.sqlite"),
        DuckDBSource(type="duckdb", name="gone", path="missing.duckdb"),
    ):
        conn = create_connector(source, project_dir=tmp_path, limits=limits)
        with pytest.raises(WardedError) as exc:
            conn.introspect(IntrospectionScope())
        assert exc.value.code is ErrorCode.SOURCE_UNAVAILABLE
        assert not (tmp_path / source.path).exists()  # read-only open never creates a file


# --------------------------------------------------------------------------- networked


def test_hardening_profiles() -> None:
    pg = hardening_for(SourceType.POSTGRES)
    assert pg.sqlglot_dialect == "postgres" and pg.begin_read_only
    assert pg.statement_timeout is not None
    assert pg.statement_timeout(0.5) == "SET LOCAL statement_timeout = 500"
    assert hardening_for(SourceType.MYSQL).driver_extra == "mysql"
    for st in (SourceType.SNOWFLAKE, SourceType.BIGQUERY, SourceType.DATABRICKS):
        assert hardening_for(st).sqlglot_dialect == st.value
    with pytest.raises(WardedError) as exc:
        hardening_for(SourceType.SQLITE)
    assert exc.value.code is ErrorCode.CONFIG_INVALID


def test_postgres_on_connect_sets_read_only_and_timeout() -> None:
    executed: list[str] = []

    class Cursor:
        def execute(self, sql: str) -> None:
            executed.append(sql)

        def close(self) -> None:
            pass

    class Conn:
        autocommit = False

        def rollback(self) -> None:
            executed.append("ROLLBACK")

        def cursor(self) -> Cursor:
            return Cursor()

    conn = Conn()
    hardening_for(SourceType.POSTGRES).on_connect(conn, 2.5)
    assert executed == [
        "ROLLBACK",
        "SET default_transaction_read_only = on",
        "SET statement_timeout = 2500",
    ]
    assert conn.autocommit is False  # restored


def test_urls_come_from_env_and_never_hold_literal_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PG_URL", "postgresql://u:pw@db:5432/app")
    url = build_url(PostgresSource(type="postgres", name="pg", url_env="PG_URL"))
    assert url.drivername == "postgresql+psycopg" and url.database == "app"

    monkeypatch.setenv("MY_PW", "s3cret")
    url = build_url(
        MySQLSource(type="mysql", name="my", host="h", database="d", user="u", password_env="MY_PW")
    )
    assert url.drivername == "mysql+pymysql" and url.password == "s3cret"
    assert "s3cret" not in str(url)  # SQLAlchemy masks the password when rendering

    with pytest.raises(WardedError) as exc:
        build_url(PostgresSource(type="postgres", name="pg", url_env="NOT_SET_ANYWHERE"))
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    assert "NOT_SET_ANYWHERE" in exc.value.message

    url = build_url(BigQuerySource(type="bigquery", name="bq", project="proj"))
    assert url.drivername == "bigquery" and url.host == "proj"
    monkeypatch.setenv("DBX_TOKEN", "tok")
    url = build_url(
        DatabricksSource(
            type="databricks",
            name="dbx",
            server_hostname="x.cloud",
            http_path="/sql/1",
            access_token_env="DBX_TOKEN",
            catalog="main",
        )
    )
    assert url.query["catalog"] == "main"


def test_missing_driver_names_the_extra() -> None:
    source = SnowflakeSource(
        type="snowflake", name="snow", account="a", user="u", warehouse="w", database="d"
    )
    try:
        import snowflake.sqlalchemy  # noqa: F401
    except ImportError:
        with pytest.raises(WardedError) as exc:
            create_connector(source, project_dir=Path.cwd(), limits=LimitsConfig())
        assert exc.value.code is ErrorCode.CONFIG_INVALID
        assert "warded[snowflake]" in exc.value.message
    else:  # pragma: no cover - only when the extra is installed
        pytest.skip("snowflake extra installed")


def test_create_connector_does_not_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PG_URL", "postgresql://u:pw@127.0.0.1:1/app")
    conn = create_connector(
        PostgresSource(type="postgres", name="pg", url_env="PG_URL"),
        project_dir=Path.cwd(),
        limits=LimitsConfig(),
    )
    assert isinstance(conn, SqlAlchemyConnector)
    assert (conn.name, conn.dialect, conn.source_type) == ("pg", "postgres", SourceType.POSTGRES)
    with pytest.raises(WardedError) as exc:  # nothing listens on port 1
        conn.execute("SELECT 1", max_rows=1, timeout_s=2)
    assert exc.value.code is ErrorCode.SOURCE_UNAVAILABLE
    assert "pw" not in exc.value.message
    conn.close()
