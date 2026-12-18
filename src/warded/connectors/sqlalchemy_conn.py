"""SQLAlchemy-based connector for networked databases. Owner: WP-1.

One class, parameterised by a ``DialectHardening`` per backend:

==========  ==============  ======================================================
backend     driver extra    read-only + timeout on each new connection
==========  ==============  ======================================================
postgres    psycopg         ``default_transaction_read_only = on``; every statement in
                            ``BEGIN READ ONLY``; ``statement_timeout`` (ms)
mysql       pymysql         ``SET SESSION TRANSACTION READ ONLY``; ``max_execution_time``
snowflake   snowflake-      ``STATEMENT_TIMEOUT_IN_SECONDS``; use a role with only
            sqlalchemy      SELECT grants (documented requirement)
bigquery    sqlalchemy-     job timeout and ``maximum_bytes_billed``; credentials with
            bigquery        dataViewer + jobUser only
databricks  databricks-     ``statement_timeout``; a principal with SELECT/USE only
            sqlalchemy
==========  ==============  ======================================================

The service credential is the only hard backend boundary: scope it tightly
(docs/DESIGN.md section 10). Statements are sent with ``exec_driver_sql`` exactly as
rendered; rows are streamed with ``stream_results`` and ``fetchmany``.

Implementation notes:

- Postgres opens each transaction with ``SET TRANSACTION READ ONLY`` (the first
  statement of the transaction, equivalent to ``BEGIN READ ONLY``) and narrows the
  timeout per call with ``SET LOCAL statement_timeout``.
- A ``Watchdog`` calls the DBAPI connection's ``cancel()`` where the driver has one
  (psycopg); other drivers rely on the backend's own statement timeout.
- Statements run with ``no_parameters=True`` so ``%`` in SQL text is never read as a
  DBAPI placeholder.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final

import sqlalchemy as sa
from sqlalchemy.engine import URL, Connection, Engine, make_url
from sqlalchemy.exc import ArgumentError, NoSuchModuleError, SQLAlchemyError

from warded.config.models import (
    BigQuerySource,
    DatabricksSource,
    LimitsConfig,
    MySQLSource,
    PostgresSource,
    SnowflakeSource,
)
from warded.connectors.base import (
    Watchdog,
    classify_backend_error,
    fetch_bounded,
    native_to_data_type,
    scope_allows,
)
from warded.errors import ErrorCode, WardedError
from warded.ir import (
    FetchResult,
    IntrospectionScope,
    RawColumn,
    SnapshotColumn,
    SnapshotRelation,
    SourceSnapshot,
)
from warded.types import RelationKind, SourceType

__all__ = ["DialectHardening", "SqlAlchemyConnector", "build_url", "hardening_for"]

NetworkSource = PostgresSource | MySQLSource | SnowflakeSource | BigQuerySource | DatabricksSource


@dataclass(frozen=True, slots=True)
class DialectHardening:
    """Per-backend settings applied to every pooled DBAPI connection."""

    source_type: SourceType
    sqlglot_dialect: str
    driver_extra: str  # pip extra that provides the driver, for error messages
    on_connect: Callable[[object, float], None]  # (dbapi_connection, statement_timeout_s)
    begin_read_only: str | None  # statement that opens a read-only transaction, if any
    driver_module: str = ""  # importable module that proves the driver is installed
    statement_timeout: Callable[[float], str | None] | None = None  # per-call timeout SQL


# --------------------------------------------------------------------------- hardening


def _ms(timeout_s: float) -> int:
    return max(1, int(timeout_s * 1000))


def _secs(timeout_s: float) -> int:
    return max(1, int(timeout_s + 0.999))


def _run_session(dbapi_connection: Any, statements: list[str], *, autocommit: bool) -> None:
    """Run session statements on a raw DBAPI connection, outside any transaction where
    the driver supports autocommit (a rolled-back ``SET`` would otherwise be undone)."""
    previous = getattr(dbapi_connection, "autocommit", None) if autocommit else None
    if autocommit and previous is not None:
        if previous is False:
            dbapi_connection.rollback()  # autocommit can only change outside a transaction
        dbapi_connection.autocommit = True
    cursor = dbapi_connection.cursor()
    try:
        for statement in statements:
            cursor.execute(statement)
    finally:
        cursor.close()
        if autocommit and previous is not None:
            dbapi_connection.autocommit = previous


def _postgres_on_connect(dbapi_connection: Any, timeout_s: float) -> None:
    _run_session(
        dbapi_connection,
        [
            "SET default_transaction_read_only = on",
            f"SET statement_timeout = {_ms(timeout_s)}",
        ],
        autocommit=True,
    )


def _mysql_on_connect(dbapi_connection: Any, timeout_s: float) -> None:
    _run_session(
        dbapi_connection,
        [
            "SET SESSION TRANSACTION READ ONLY",
            f"SET SESSION max_execution_time = {_ms(timeout_s)}",
        ],
        autocommit=False,
    )


def _snowflake_on_connect(dbapi_connection: Any, timeout_s: float) -> None:
    _run_session(
        dbapi_connection,
        [f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {_secs(timeout_s)}"],
        autocommit=False,
    )


def _databricks_on_connect(dbapi_connection: Any, timeout_s: float) -> None:
    _run_session(
        dbapi_connection, [f"SET STATEMENT_TIMEOUT = {_secs(timeout_s)}"], autocommit=False
    )


def _no_session_setup(_dbapi_connection: Any, _timeout_s: float) -> None:
    """BigQuery: timeouts and byte caps travel with each job (engine options)."""


_HARDENING: Final[dict[SourceType, DialectHardening]] = {
    SourceType.POSTGRES: DialectHardening(
        source_type=SourceType.POSTGRES,
        sqlglot_dialect="postgres",
        driver_extra="postgres",
        on_connect=_postgres_on_connect,
        begin_read_only="SET TRANSACTION READ ONLY",
        driver_module="psycopg",
        statement_timeout=lambda s: f"SET LOCAL statement_timeout = {_ms(s)}",
    ),
    SourceType.MYSQL: DialectHardening(
        source_type=SourceType.MYSQL,
        sqlglot_dialect="mysql",
        driver_extra="mysql",
        on_connect=_mysql_on_connect,
        begin_read_only=None,  # the session default is READ ONLY
        driver_module="pymysql",
        statement_timeout=lambda s: f"SET SESSION max_execution_time = {_ms(s)}",
    ),
    SourceType.SNOWFLAKE: DialectHardening(
        source_type=SourceType.SNOWFLAKE,
        sqlglot_dialect="snowflake",
        driver_extra="snowflake",
        on_connect=_snowflake_on_connect,
        begin_read_only=None,
        driver_module="snowflake.sqlalchemy",
        statement_timeout=lambda s: f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {_secs(s)}",
    ),
    SourceType.BIGQUERY: DialectHardening(
        source_type=SourceType.BIGQUERY,
        sqlglot_dialect="bigquery",
        driver_extra="bigquery",
        on_connect=_no_session_setup,
        begin_read_only=None,
        driver_module="sqlalchemy_bigquery",
    ),
    SourceType.DATABRICKS: DialectHardening(
        source_type=SourceType.DATABRICKS,
        sqlglot_dialect="databricks",
        driver_extra="databricks",
        on_connect=_databricks_on_connect,
        begin_read_only=None,
        driver_module="databricks.sqlalchemy",
        statement_timeout=lambda s: f"SET STATEMENT_TIMEOUT = {_secs(s)}",
    ),
}

_SYSTEM_SCHEMAS: Final = frozenset(
    {"information_schema", "pg_catalog", "pg_toast", "mysql", "performance_schema", "sys"}
)


def hardening_for(source_type: SourceType) -> DialectHardening:
    """Hardening profile for a networked backend. Raises CONFIG_INVALID for SQLite/DuckDB."""
    try:
        return _HARDENING[source_type]
    except KeyError:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"Source type '{source_type}' is not served by the SQLAlchemy connector.",
        ) from None


def driver_installed(module: str) -> bool:
    """True when ``module`` (possibly dotted) can be imported, without importing it."""
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


# --------------------------------------------------------------------------- URLs


def _env(source: str, var: str, what: str) -> str:
    value = os.environ.get(var)
    if not value:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"Source '{source}': environment variable {var} ({what}) is not set.",
            details={"source": source, "env": var},
        )
    return value


def build_url(config: NetworkSource) -> URL:
    """SQLAlchemy URL for a networked source. Secrets come only from ``*_env`` variables."""
    name = config.name
    if isinstance(config, PostgresSource | MySQLSource):
        driver = "postgresql+psycopg" if isinstance(config, PostgresSource) else "mysql+pymysql"
        if config.url_env is not None:
            try:
                url = make_url(_env(name, config.url_env, "connection URL"))
            except ArgumentError:
                raise WardedError(
                    ErrorCode.CONFIG_INVALID,
                    f"Source '{name}': {config.url_env} does not hold a valid database URL.",
                    details={"source": name, "env": config.url_env},
                ) from None
            if url.drivername in ("postgres", "postgresql", "mysql"):
                url = url.set(drivername=driver)
        else:
            password = _env(name, config.password_env, "password") if config.password_env else None
            url = URL.create(
                driver,
                username=config.user,
                password=password,
                host=config.host,
                port=config.port,
                database=config.database,
            )
        query = dict(config.options)
        if isinstance(config, PostgresSource) and config.sslmode:
            query["sslmode"] = config.sslmode
        return url.update_query_dict(query) if query else url
    if isinstance(config, SnowflakeSource):
        password = _env(name, config.password_env, "password") if config.password_env else None
        query = {"warehouse": config.warehouse}
        if config.role:
            query["role"] = config.role
        return URL.create(
            "snowflake",
            username=config.user,
            password=password,
            host=config.account,
            database=f"{config.database}/{config.default_schema}",
            query=query,
        )
    if isinstance(config, BigQuerySource):
        return URL.create("bigquery", host=config.project)
    token = _env(name, config.access_token_env, "access token")
    return URL.create(
        "databricks",
        username="token",
        password=token,
        host=config.server_hostname,
        query={
            "http_path": config.http_path,
            "catalog": config.catalog,
            "schema": config.default_schema,
        },
    )


def _engine_kwargs(config: NetworkSource) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"pool_size": config.pool_size, "max_overflow": 0}
    kwargs["pool_pre_ping"] = True
    if isinstance(config, SnowflakeSource) and config.private_key_path_env:
        key_path = _env(config.name, config.private_key_path_env, "private key path")
        kwargs["connect_args"] = {"private_key_file": key_path}
    if isinstance(config, BigQuerySource):
        if config.location:
            kwargs["location"] = config.location
        if config.credentials_path_env:
            kwargs["credentials_path"] = _env(
                config.name, config.credentials_path_env, "credentials path"
            )
        if config.max_bytes_billed is not None:
            bigquery: Any = importlib.import_module("google.cloud.bigquery")
            kwargs["default_query_job_config"] = bigquery.QueryJobConfig(
                maximum_bytes_billed=config.max_bytes_billed
            )
    return kwargs


# --------------------------------------------------------------------------- connector


class SqlAlchemyConnector:
    """Implements ``warded.interfaces.Connector`` over a SQLAlchemy engine."""

    def __init__(self, config: NetworkSource, *, limits: LimitsConfig) -> None:
        self._config = config
        self._limits = limits
        self._hardening = hardening_for(SourceType(config.type))
        module = self._hardening.driver_module
        if module and not driver_installed(module):
            extra = self._hardening.driver_extra
            raise WardedError(
                ErrorCode.CONFIG_INVALID,
                f"Source '{config.name}' needs the {extra} driver: pip install 'warded[{extra}]'.",
                details={"source": config.name, "extra": extra},
            )
        self._lock = threading.Lock()
        self._engine: Engine | None = None
        self._closed = False

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def source_type(self) -> SourceType:
        return self._hardening.source_type

    @property
    def dialect(self) -> str:
        return self._hardening.sqlglot_dialect

    # ------------------------------------------------------------------ engine

    def _budget(self, timeout_s: float) -> float:
        own = self._config.statement_timeout_s
        return min(timeout_s, own) if own is not None else timeout_s

    def _error(self, exc: BaseException) -> WardedError:
        return classify_backend_error(exc, source=self.name, dialect=self.dialect)

    def _get_engine(self) -> Engine:
        with self._lock:
            if self._closed:
                raise WardedError(ErrorCode.SOURCE_UNAVAILABLE, f"Source '{self.name}' is closed.")
            if self._engine is not None:
                return self._engine
            url = build_url(self._config)
            try:
                engine = sa.create_engine(url, **_engine_kwargs(self._config))
            except (NoSuchModuleError, ImportError) as exc:
                extra = self._hardening.driver_extra
                raise WardedError(
                    ErrorCode.CONFIG_INVALID,
                    f"Source '{self.name}' needs the {extra} driver: "
                    f"pip install 'warded[{extra}]' ({type(exc).__name__}).",
                    details={"source": self.name, "extra": extra},
                ) from None
            session_timeout = self._budget(self._limits.statement_timeout_s)
            on_connect = self._hardening.on_connect

            def _harden(dbapi_connection: object, _record: object) -> None:
                on_connect(dbapi_connection, session_timeout)

            sa.event.listen(engine, "connect", _harden)
            self._engine = engine
            return engine

    def _begin(self, conn: Connection, timeout_s: float) -> None:
        """Open the call's read-only transaction and narrow its timeout."""
        if self._hardening.begin_read_only:
            conn.exec_driver_sql(self._hardening.begin_read_only)
        if self._hardening.statement_timeout is not None:
            statement = self._hardening.statement_timeout(timeout_s)
            if statement:
                conn.exec_driver_sql(statement)

    # ------------------------------------------------------------------ Connector

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        """Use ``sqlalchemy.inspect`` bounded by ``scope``. Native catalog: the database
        (Postgres/Snowflake/Databricks catalog/BigQuery project); MySQL has none."""
        engine = self._get_engine()
        relations: list[SnapshotRelation] = []
        truncated = False
        try:
            with engine.connect() as conn:
                self._begin(conn, self._budget(self._limits.statement_timeout_s))
                native_catalog = self._native_catalog(conn)
                inspector = sa.inspect(conn)
                default_schema = inspector.default_schema_name
                for schema in sorted(inspector.get_schema_names()):
                    if scope.schemas is not None and schema not in scope.schemas:
                        continue
                    if schema.lower() in _SYSTEM_SCHEMAS or schema.lower().startswith(
                        ("pg_temp", "pg_toast")
                    ):
                        continue
                    objects = [(n, RelationKind.TABLE) for n in inspector.get_table_names(schema)]
                    if scope.views:
                        objects += [
                            (n, RelationKind.VIEW) for n in inspector.get_view_names(schema)
                        ]
                    for name, kind in sorted(objects):
                        if not scope_allows(scope, schema, name):
                            continue
                        if len(relations) >= scope.max_relations:
                            truncated = True
                            break
                        relations.append(
                            self._relation(inspector, schema, name, kind, native_catalog)
                        )
                    if truncated:
                        break
        except SQLAlchemyError as exc:
            raise self._error(exc) from None
        return SourceSnapshot(
            source=self.name,
            relations=tuple(relations),
            native_catalog=native_catalog,
            default_schema=default_schema,
            truncated=truncated,
        )

    def _native_catalog(self, conn: Connection) -> str | None:
        config = self._config
        if isinstance(config, PostgresSource):
            value = conn.exec_driver_sql("SELECT current_database()").scalar()
            return str(value) if value is not None else None
        if isinstance(config, SnowflakeSource):
            return config.database
        if isinstance(config, BigQuerySource):
            return config.project
        if isinstance(config, DatabricksSource):
            return config.catalog
        return None

    def _relation(
        self,
        inspector: sa.Inspector,
        schema: str,
        name: str,
        kind: RelationKind,
        native_catalog: str | None,
    ) -> SnapshotRelation:
        dialect = self._hardening.sqlglot_dialect
        columns: list[SnapshotColumn] = []
        for col in inspector.get_columns(name, schema=schema):
            col_type = col["type"]
            try:
                native = str(col_type.compile(dialect=inspector.bind.dialect))
            except Exception:  # some reflected types cannot render; keep their class name
                native = type(col_type).__name__.upper()
            comment = col.get("comment")
            columns.append(
                SnapshotColumn(
                    name=str(col["name"]),
                    native_type=native,
                    data_type=native_to_data_type(native, dialect=dialect),
                    nullable=bool(col.get("nullable", True)),
                    description=str(comment) if comment else None,
                )
            )
        description: str | None = None
        try:
            text = inspector.get_table_comment(name, schema=schema).get("text")
            description = str(text) if text else None
        except (NotImplementedError, SQLAlchemyError):
            description = None
        return SnapshotRelation(
            schema=schema,
            name=name,
            kind=kind,
            columns=tuple(columns),
            native_catalog=native_catalog,
            description=description,
        )

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        budget = self._budget(timeout_s)
        engine = self._get_engine()
        started = time.monotonic()
        columns: tuple[RawColumn, ...] = ()
        rows: list[tuple[object, ...]] = []
        overflow = False
        fired = False
        try:
            with engine.connect() as conn:
                dbapi: Any = conn.connection.dbapi_connection
                cancel = getattr(dbapi, "cancel", None)
                with Watchdog(budget, cancel=cancel if callable(cancel) else _noop) as watchdog:
                    try:
                        self._begin(conn, budget)
                        result = conn.execution_options(
                            stream_results=True, no_parameters=True
                        ).exec_driver_sql(sql)
                        if result.returns_rows:
                            columns = tuple(RawColumn(str(k)) for k in list(result.keys()))
                            rows, overflow = fetch_bounded(
                                lambda n: [tuple(r) for r in result.fetchmany(n)],
                                max_rows=max_rows,
                            )
                        result.close()
                    finally:
                        fired = watchdog.fired
                conn.rollback()
        except SQLAlchemyError as exc:
            if fired:
                raise WardedError(
                    ErrorCode.TIMEOUT,
                    f"Source '{self.name}' cancelled the statement after {budget:g} s.",
                    details={"source": self.name, "timeout_s": budget},
                ) from None
            raise self._error(exc) from None
        return FetchResult(
            columns=columns,
            rows=rows,
            overflow=overflow,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )

    def ping(self) -> None:
        self.execute("SELECT 1", max_rows=1, timeout_s=self._budget(5.0))

    def close(self) -> None:
        with self._lock:
            self._closed = True
            engine, self._engine = self._engine, None
        if engine is not None:
            engine.dispose()


def _noop() -> None:
    return None
