"""SQLite connector (stdlib ``sqlite3``). Owner: WP-1.

Hardening, all applied on every new connection:

- open ``file:<path>?mode=ro`` with ``uri=True``; ``PRAGMA query_only = ON``
- ``set_authorizer``: allow only SQLITE_SELECT, SQLITE_READ, SQLITE_FUNCTION (for
  functions on the guard's allow-list) and SQLITE_RECURSIVE; deny everything else,
  including ATTACH, PRAGMA and any write
- ``enable_load_extension(False)``
- ``setlimit``: SQLITE_LIMIT_LENGTH bounded by ``limits.max_value_bytes``;
  SQLITE_LIMIT_ATTACHED = 0
- register deterministic UDF ``warded_sha256(text) -> hex`` used by hash masks
- timeout: ``set_progress_handler`` checks a monotonic deadline and aborts; aborted
  statements raise TIMEOUT
"""

from __future__ import annotations

from pathlib import Path

from warded.config.models import LimitsConfig, SqliteSource
from warded.ir import FetchResult, IntrospectionScope, SourceSnapshot
from warded.types import SourceType

__all__ = ["SqliteConnector"]


class SqliteConnector:
    """Implements ``warded.interfaces.Connector`` for SQLite files."""

    def __init__(self, config: SqliteSource, *, project_dir: Path, limits: LimitsConfig) -> None:
        raise NotImplementedError("WP-1: SqliteConnector")

    @property
    def name(self) -> str:
        raise NotImplementedError

    @property
    def source_type(self) -> SourceType:
        return SourceType.SQLITE

    @property
    def dialect(self) -> str:
        return "sqlite"

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        """Read ``sqlite_schema`` and ``PRAGMA table_xinfo`` on a connection that is not
        exposed to callers. Schema is ``main``; native catalog is None."""
        raise NotImplementedError("WP-1: SqliteConnector.introspect")

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        raise NotImplementedError("WP-1: SqliteConnector.execute")

    def ping(self) -> None:
        raise NotImplementedError("WP-1: SqliteConnector.ping")

    def close(self) -> None:
        raise NotImplementedError("WP-1: SqliteConnector.close")
