"""DuckDB connector (native ``duckdb`` driver). Owner: WP-1.

Hardening on every connection, in this order:

- ``duckdb.connect(path, read_only=True, config={...})`` with
  ``enable_external_access = false`` (no files, HTTP, S3, replacement scans on paths),
  ``autoinstall_known_extensions = false``, ``autoload_known_extensions = false``,
  ``memory_limit`` and ``threads`` from the source config
- then ``SET lock_configuration = true`` so SQL cannot change any setting
- timeout: a ``Watchdog`` calls ``connection.interrupt()``; interrupted statements
  raise TIMEOUT; out-of-memory raises RESULT_TOO_LARGE
- native catalog = the database name (``current_database()``), default schema ``main``
"""

from __future__ import annotations

from pathlib import Path

from warded.config.models import DuckDBSource, LimitsConfig
from warded.ir import FetchResult, IntrospectionScope, SourceSnapshot
from warded.types import SourceType

__all__ = ["DuckDBConnector"]


class DuckDBConnector:
    """Implements ``warded.interfaces.Connector`` for DuckDB files."""

    def __init__(self, config: DuckDBSource, *, project_dir: Path, limits: LimitsConfig) -> None:
        raise NotImplementedError("WP-1: DuckDBConnector")

    @property
    def name(self) -> str:
        raise NotImplementedError

    @property
    def source_type(self) -> SourceType:
        return SourceType.DUCKDB

    @property
    def dialect(self) -> str:
        return "duckdb"

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        raise NotImplementedError("WP-1: DuckDBConnector.introspect")

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        raise NotImplementedError("WP-1: DuckDBConnector.execute")

    def ping(self) -> None:
        raise NotImplementedError("WP-1: DuckDBConnector.ping")

    def close(self) -> None:
        raise NotImplementedError("WP-1: DuckDBConnector.close")
