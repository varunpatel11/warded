"""Connectors: one read-only connection layer per backend. Owner: WP-1.

Choice of driver layer (docs/DESIGN.md section 9.1):

- SQLite and DuckDB use their native Python drivers. They give the strongest read-only
  hooks (SQLite authorizer and ``mode=ro``; DuckDB ``read_only``, ``enable_external_access
  = false`` and ``lock_configuration``) with no extra dependency.
- Postgres, MySQL, Snowflake, BigQuery and Databricks use SQLAlchemy 2.0 Core: pooling,
  URL handling and maintained dialect packages for every target, with per-dialect
  hardening applied on each new DBAPI connection.
- ADBC is deferred: agent-sized results do not need Arrow transfer, and ADBC driver
  maturity varies by maintainer. It can be added behind the same ``Connector`` protocol.
"""

from __future__ import annotations

from pathlib import Path

from warded.config.models import (
    BigQuerySource,
    DatabricksSource,
    DuckDBSource,
    LimitsConfig,
    MySQLSource,
    PostgresSource,
    SnowflakeSource,
    SourceConfig,
    SqliteSource,
)
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Connector

__all__ = ["create_connector"]


def create_connector(
    source: SourceConfig,
    *,
    project_dir: Path,
    limits: LimitsConfig,
    spill_dir: Path | None = None,
) -> Connector:
    """Build the connector for one configured source.

    Imports optional drivers lazily. A missing driver raises CONFIG_INVALID naming the
    extra to install, e.g. ``pip install 'warded[postgres]'``. Does not connect yet;
    the first ``introspect``/``execute``/``ping`` does. ``spill_dir`` is where a DuckDB
    source may spill (a sandbox worker's private directory); None turns spilling off.
    """
    if isinstance(source, SqliteSource):
        from warded.connectors.sqlite_conn import SqliteConnector

        return SqliteConnector(source, project_dir=project_dir, limits=limits)
    if isinstance(source, DuckDBSource):
        from warded.connectors.duckdb_conn import DuckDBConnector

        return DuckDBConnector(source, project_dir=project_dir, limits=limits, spill_dir=spill_dir)
    if isinstance(
        source, PostgresSource | MySQLSource | SnowflakeSource | BigQuerySource | DatabricksSource
    ):
        from warded.connectors.sqlalchemy_conn import SqlAlchemyConnector

        return SqlAlchemyConnector(source, limits=limits)
    raise WardedError(  # pragma: no cover - the config union is exhaustive
        ErrorCode.CONFIG_INVALID, f"Unsupported source type for source '{source.name}'."
    )
