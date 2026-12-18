"""DuckDB connector (native ``duckdb`` driver). Owner: WP-1.

Hardening on every connection, in this order:

- ``duckdb.connect(path, read_only=True, config={...})`` with
  ``enable_external_access = false`` (no files, HTTP, S3, replacement scans on paths),
  ``autoinstall_known_extensions = false``, ``autoload_known_extensions = false``,
  ``memory_limit`` and ``threads`` from the source config, and spilling confined
  (``spill_settings``): to ``<spill_dir>/source-<name>`` with ``max_temp_directory_size``
  = ``limits.max_spill_mb`` in a sandbox worker, off everywhere else. DuckDB's default
  (``<database>.tmp`` beside the source file, up to 90% of the free disk) is never used.
- then ``SET lock_configuration = true`` so SQL cannot change any setting
- timeout: a ``Watchdog`` calls ``connection.interrupt()``; interrupted statements
  raise TIMEOUT; out-of-memory raises RESULT_TOO_LARGE
- native catalog = the database name (``current_database()``), default schema ``main``

Implementation notes: one database instance per connector, opened lazily; every
statement runs on its own ``cursor()`` (a connection that shares the instance and its
locked configuration), so concurrent calls never share a connection and an interrupt
only reaches the statement it was meant for.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Final

import duckdb

from warded.config.loader import resolve_project_path
from warded.config.models import DuckDBSource, LimitsConfig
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

__all__ = ["DuckDBConnector", "spill_settings"]

DEFAULT_SCHEMA: Final = "main"
_SYSTEM_SCHEMAS: Final = frozenset({"information_schema", "pg_catalog"})

_RELATIONS_SQL: Final = """
SELECT schema_name, table_name, 'table' AS kind, comment
FROM duckdb_tables()
WHERE database_name = current_database() AND NOT internal AND NOT temporary
UNION ALL
SELECT schema_name, view_name, 'view' AS kind, comment
FROM duckdb_views()
WHERE database_name = current_database() AND NOT internal AND NOT temporary
ORDER BY 1, 2
"""
_COLUMNS_SQL: Final = """
SELECT schema_name, table_name, column_name, data_type, is_nullable, comment
FROM duckdb_columns()
WHERE database_name = current_database()
ORDER BY schema_name, table_name, column_index
"""


def spill_settings(directory: Path | None, max_mb: int) -> dict[str, Any]:
    """DuckDB settings for data spilled out of memory: into ``directory`` (DuckDB creates
    it on the first spill and removes it when the database closes) and at most
    ``max_mb``, or no spilling at all when there is no directory or no budget. An
    explicit empty ``temp_directory`` is what keeps DuckDB from its defaults: a
    ``<database>.tmp`` directory beside the database file, ``.tmp`` in the working
    directory for an in-memory database, and up to 90% of the free disk."""
    if directory is None or max_mb <= 0:
        return {"temp_directory": ""}
    return {"temp_directory": str(directory), "max_temp_directory_size": f"{max_mb}MB"}


class DuckDBConnector:
    """Implements ``warded.interfaces.Connector`` for DuckDB files. ``spill_dir`` is the
    private directory of a sandbox worker (None: spilling off)."""

    def __init__(
        self,
        config: DuckDBSource,
        *,
        project_dir: Path,
        limits: LimitsConfig,
        spill_dir: Path | None = None,
    ) -> None:
        self._config = config
        self._limits = limits
        self._spill = spill_dir / f"source-{config.name}" if spill_dir is not None else None
        self._path = resolve_project_path(project_dir, config.path).resolve()
        self._lock = threading.Lock()
        self._db: duckdb.DuckDBPyConnection | None = None
        self._closed = False

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def source_type(self) -> SourceType:
        return SourceType.DUCKDB

    @property
    def dialect(self) -> str:
        return "duckdb"

    # ------------------------------------------------------------------ connections

    def _budget(self, timeout_s: float) -> float:
        own = self._config.statement_timeout_s
        return min(timeout_s, own) if own is not None else timeout_s

    def _error(self, exc: BaseException) -> WardedError:
        return classify_backend_error(exc, source=self.name, dialect=self.dialect)

    def _database(self) -> duckdb.DuckDBPyConnection:
        with self._lock:
            if self._closed:
                raise WardedError(ErrorCode.SOURCE_UNAVAILABLE, f"Source '{self.name}' is closed.")
            if self._db is not None:
                return self._db
            if not self._path.is_file():
                raise WardedError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    f"Source '{self.name}' is unavailable: database file not found.",
                    details={"source": self.name},
                )
            settings: dict[str, Any] = {
                "enable_external_access": False,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
                "memory_limit": f"{self._config.memory_limit_mb}MB",
                "threads": self._config.threads,
                **spill_settings(self._spill, self._limits.max_spill_mb),
            }
            try:
                db = duckdb.connect(str(self._path), read_only=True, config=settings)
            except duckdb.Error as exc:
                raise self._error(exc) from None
            try:
                # DuckDB caches database instances per file within a process: a second
                # connector for the same file joins an instance that is already locked.
                locked = db.execute("SELECT current_setting('lock_configuration')").fetchone()
                if not (locked and locked[0] is True):
                    db.execute("SET lock_configuration = true")
                external = db.execute("SELECT current_setting('enable_external_access')").fetchone()
            except duckdb.Error as exc:
                db.close()
                raise self._error(exc) from None
            if not external or external[0] is not False:
                db.close()  # joined an instance opened elsewhere without our hardening
                raise WardedError(
                    ErrorCode.SOURCE_UNAVAILABLE,
                    f"Source '{self.name}' is unavailable: the database is already open "
                    "in this process with external access enabled.",
                    details={"source": self.name},
                )
            self._db = db
            return db

    def _cursor(self) -> duckdb.DuckDBPyConnection:
        db = self._database()
        try:
            return db.cursor()
        except duckdb.Error as exc:
            raise self._error(exc) from None

    def _run(
        self, sql: str, *, max_rows: int, timeout_s: float
    ) -> tuple[tuple[RawColumn, ...], list[tuple[object, ...]], bool]:
        budget = self._budget(timeout_s)
        cursor = self._cursor()
        try:
            with Watchdog(budget, cancel=cursor.interrupt) as watchdog:
                try:
                    cursor.execute(sql)
                    description = cursor.description or []
                    columns = tuple(RawColumn(str(d[0]), str(d[1])) for d in description)
                    rows, overflow = (
                        fetch_bounded(cursor.fetchmany, max_rows=max_rows)
                        if description
                        else ([], False)
                    )
                except duckdb.Error as exc:
                    failure: duckdb.Error | None = exc
                else:
                    failure = None
            if failure is not None:
                if watchdog.fired or isinstance(failure, duckdb.InterruptException):
                    raise WardedError(
                        ErrorCode.TIMEOUT,
                        f"Source '{self.name}' cancelled the statement after {budget:g} s.",
                        details={"source": self.name, "timeout_s": budget},
                    ) from None
                raise self._error(failure) from None
        finally:
            cursor.close()
        return columns, rows, overflow

    # ------------------------------------------------------------------ Connector

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        timeout = self._limits.statement_timeout_s
        cap = 10_000_000
        _, info, _ = self._run(
            "SELECT current_database(), current_schema()", max_rows=1, timeout_s=timeout
        )
        native_catalog = str(info[0][0]) if info else None
        _, objects, _ = self._run(_RELATIONS_SQL, max_rows=cap, timeout_s=timeout)
        _, column_rows, _ = self._run(_COLUMNS_SQL, max_rows=cap, timeout_s=timeout)

        by_table: dict[tuple[str, str], list[SnapshotColumn]] = {}
        for schema, table, col, data_type, nullable, comment in column_rows:
            by_table.setdefault((str(schema), str(table)), []).append(
                SnapshotColumn(
                    name=str(col),
                    native_type=str(data_type),
                    data_type=native_to_data_type(str(data_type), dialect="duckdb"),
                    nullable=bool(nullable),
                    description=str(comment) if comment else None,
                )
            )

        relations: list[SnapshotRelation] = []
        truncated = False
        for schema, name, kind_text, comment in objects:
            schema, name = str(schema), str(name)
            kind = RelationKind.VIEW if kind_text == "view" else RelationKind.TABLE
            if schema in _SYSTEM_SCHEMAS or name.lower().startswith("duckdb_"):
                continue
            if kind is RelationKind.VIEW and not scope.views:
                continue
            if not scope_allows(scope, schema, name):
                continue
            if len(relations) >= scope.max_relations:
                truncated = True
                break
            relations.append(
                SnapshotRelation(
                    schema=schema,
                    name=name,
                    kind=kind,
                    columns=tuple(by_table.get((schema, name), ())),
                    native_catalog=native_catalog,
                    description=str(comment) if comment else None,
                )
            )
        return SourceSnapshot(
            source=self.name,
            relations=tuple(relations),
            native_catalog=native_catalog,
            default_schema=DEFAULT_SCHEMA,
            truncated=truncated,
        )

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        started = time.monotonic()
        columns, rows, overflow = self._run(sql, max_rows=max_rows, timeout_s=timeout_s)
        return FetchResult(
            columns=columns,
            rows=rows,
            overflow=overflow,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )

    def ping(self) -> None:
        self._run("SELECT 1", max_rows=1, timeout_s=self._budget(5.0))

    def close(self) -> None:
        with self._lock:
            self._closed = True
            db, self._db = self._db, None
        if db is not None:
            db.close()
