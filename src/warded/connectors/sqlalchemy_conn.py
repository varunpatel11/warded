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
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from warded.config.models import (
    BigQuerySource,
    DatabricksSource,
    LimitsConfig,
    MySQLSource,
    PostgresSource,
    SnowflakeSource,
)
from warded.ir import FetchResult, IntrospectionScope, SourceSnapshot
from warded.types import SourceType

__all__ = ["DialectHardening", "SqlAlchemyConnector", "hardening_for"]

NetworkSource = PostgresSource | MySQLSource | SnowflakeSource | BigQuerySource | DatabricksSource


@dataclass(frozen=True, slots=True)
class DialectHardening:
    """Per-backend settings applied to every pooled DBAPI connection."""

    source_type: SourceType
    sqlglot_dialect: str
    driver_extra: str  # pip extra that provides the driver, for error messages
    on_connect: Callable[[object, float], None]  # (dbapi_connection, statement_timeout_s)
    begin_read_only: str | None  # statement that opens a read-only transaction, if any


def hardening_for(source_type: SourceType) -> DialectHardening:
    """Hardening profile for a networked backend. Raises CONFIG_INVALID for SQLite/DuckDB."""
    raise NotImplementedError("WP-1: hardening_for")


class SqlAlchemyConnector:
    """Implements ``warded.interfaces.Connector`` over a SQLAlchemy engine."""

    def __init__(self, config: NetworkSource, *, limits: LimitsConfig) -> None:
        raise NotImplementedError("WP-1: SqlAlchemyConnector")

    @property
    def name(self) -> str:
        raise NotImplementedError

    @property
    def source_type(self) -> SourceType:
        raise NotImplementedError

    @property
    def dialect(self) -> str:
        raise NotImplementedError

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        """Use ``sqlalchemy.inspect`` bounded by ``scope``. Native catalog: the database
        (Postgres/Snowflake/Databricks catalog/BigQuery project); MySQL has none."""
        raise NotImplementedError("WP-1: SqlAlchemyConnector.introspect")

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        raise NotImplementedError("WP-1: SqlAlchemyConnector.execute")

    def ping(self) -> None:
        raise NotImplementedError("WP-1: SqlAlchemyConnector.ping")

    def close(self) -> None:
        raise NotImplementedError("WP-1: SqlAlchemyConnector.close")
