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

Implementation notes:

- SQLite applies SQLITE_LIMIT_LENGTH to the SQL text too, so the limit is
  ``max(max_value_bytes, 8 * max_sql_chars)``: rendered SQL (with governed scans
  inlined) is longer than the caller's text. Cell sizes are also capped by the shaper.
- The authorizer additionally denies reads of SQLite's own ``sqlite_*`` tables and a
  few file and extension functions, as defence in depth behind the guard.
- A ``Watchdog`` calling ``Connection.interrupt`` backs up the progress handler.
- Connections are pooled (``pool_size``); each is used by one thread at a time.
"""

from __future__ import annotations

import hashlib
import queue
import sqlite3
import threading
import time
from pathlib import Path
from typing import Final

from warded.config.loader import resolve_project_path
from warded.config.models import LimitsConfig, SqliteSource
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

__all__ = ["SqliteConnector"]

DEFAULT_SCHEMA: Final = "main"
_PROGRESS_STEPS: Final = 1_000  # VM instructions between deadline checks

_ALLOWED_ACTIONS: Final = frozenset(
    {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
)
_DENIED_FUNCTIONS: Final = frozenset(
    {
        "load_extension", "readfile", "writefile", "edit", "fts3_tokenizer", "zipfile",
        "sqlar_compress", "sqlar_uncompress", "shell_add_schema", "sqlite_dbpage",
    }
)  # fmt: skip


def warded_sha256(value: object) -> str | None:
    """Hex SHA-256 of a value's text form (bytes are hashed as they are). NULL stays NULL."""
    if value is None:
        return None
    data = value if isinstance(value, bytes) else str(value).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _authorizer(
    action: int, arg1: str | None, arg2: str | None, _db: str | None, _trigger: str | None
) -> int:
    if action not in _ALLOWED_ACTIONS:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_READ and arg1 is not None and arg1.lower().startswith("sqlite_"):
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and arg2 is not None and arg2.lower() in _DENIED_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


class _Deadline:
    """Progress handler that aborts the running statement after a monotonic deadline."""

    __slots__ = ("deadline", "expired")

    def __init__(self, timeout_s: float) -> None:
        self.deadline = time.monotonic() + timeout_s
        self.expired = False

    def __call__(self) -> int:
        if time.monotonic() >= self.deadline:
            self.expired = True
            return 1
        return 0


class SqliteConnector:
    """Implements ``warded.interfaces.Connector`` for SQLite files."""

    def __init__(self, config: SqliteSource, *, project_dir: Path, limits: LimitsConfig) -> None:
        self._config = config
        self._limits = limits
        self._path = resolve_project_path(project_dir, config.path).resolve()
        self._uri = self._path.as_uri() + "?mode=ro"
        self._idle: queue.LifoQueue[sqlite3.Connection] = queue.LifoQueue()
        self._lock = threading.Lock()
        self._closed = False
        self._length_limit = max(limits.max_value_bytes, 8 * limits.max_sql_chars)

    @property
    def name(self) -> str:
        return self._config.name

    @property
    def source_type(self) -> SourceType:
        return SourceType.SQLITE

    @property
    def dialect(self) -> str:
        return "sqlite"

    # ------------------------------------------------------------------ connections

    def _budget(self, timeout_s: float) -> float:
        own = self._config.statement_timeout_s
        return min(timeout_s, own) if own is not None else timeout_s

    def _error(self, exc: BaseException) -> WardedError:
        return classify_backend_error(exc, source=self.name, dialect=self.dialect)

    def _connect(self, *, hardened: bool) -> sqlite3.Connection:
        if self._closed:
            raise WardedError(ErrorCode.SOURCE_UNAVAILABLE, f"Source '{self.name}' is closed.")
        if not self._path.is_file():
            raise WardedError(
                ErrorCode.SOURCE_UNAVAILABLE,
                f"Source '{self.name}' is unavailable: database file not found.",
                details={"source": self.name},
            )
        try:
            conn = sqlite3.connect(
                self._uri, uri=True, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error as exc:
            raise self._error(exc) from None
        try:
            conn.execute("PRAGMA query_only = ON")
            if hasattr(conn, "enable_load_extension"):
                conn.enable_load_extension(False)
            conn.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
            conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, self._length_limit)
            conn.create_function("warded_sha256", 1, warded_sha256, deterministic=True)
            if hardened:
                conn.set_authorizer(_authorizer)
        except sqlite3.Error as exc:
            conn.close()
            raise self._error(exc) from None
        return conn

    def _acquire(self) -> sqlite3.Connection:
        try:
            return self._idle.get_nowait()
        except queue.Empty:
            return self._connect(hardened=True)

    def _release(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            keep = not self._closed and self._idle.qsize() < self._config.pool_size
        if keep:
            self._idle.put(conn)
        else:
            conn.close()

    # ------------------------------------------------------------------ Connector

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        """Read ``sqlite_schema`` and ``PRAGMA table_xinfo`` on a connection that is not
        exposed to callers. Schema is ``main``; native catalog is None."""
        conn = self._connect(hardened=False)
        budget = self._budget(self._limits.statement_timeout_s)
        conn.set_progress_handler(_Deadline(budget), _PROGRESS_STEPS)
        try:
            objects = conn.execute(
                "SELECT type, name, coalesce(sql, '') FROM main.sqlite_master "
                "WHERE type IN ('table', 'view') ORDER BY name"
            ).fetchall()
            relations: list[SnapshotRelation] = []
            truncated = False
            for obj_type, name, ddl in objects:
                if not isinstance(name, str) or name.lower().startswith("sqlite_"):
                    continue
                kind = RelationKind.VIEW if obj_type == "view" else RelationKind.TABLE
                if kind is RelationKind.VIEW and not scope.views:
                    continue
                if str(ddl).lstrip().upper().startswith("CREATE VIRTUAL"):
                    continue  # virtual tables run module code; not exposed in v1
                if not scope_allows(scope, DEFAULT_SCHEMA, name):
                    continue
                if len(relations) >= scope.max_relations:
                    truncated = True
                    break
                cols = conn.execute(
                    'SELECT name, type, "notnull", hidden FROM pragma_table_xinfo(?, ?) '
                    "ORDER BY cid",
                    (name, DEFAULT_SCHEMA),
                ).fetchall()
                columns = tuple(
                    SnapshotColumn(
                        name=str(col_name),
                        native_type=str(col_type or ""),
                        data_type=native_to_data_type(str(col_type or ""), dialect="sqlite"),
                        nullable=not bool(notnull),
                    )
                    for col_name, col_type, notnull, hidden in cols
                    if hidden != 1  # hidden columns of virtual tables
                )
                relations.append(
                    SnapshotRelation(schema=DEFAULT_SCHEMA, name=name, kind=kind, columns=columns)
                )
        except sqlite3.Error as exc:
            raise self._error(exc) from None
        finally:
            conn.close()
        return SourceSnapshot(
            source=self.name,
            relations=tuple(relations),
            native_catalog=None,
            default_schema=DEFAULT_SCHEMA,
            truncated=truncated,
        )

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        budget = self._budget(timeout_s)
        conn = self._acquire()
        deadline = _Deadline(budget)
        conn.set_progress_handler(deadline, _PROGRESS_STEPS)
        started = time.monotonic()
        cursor: sqlite3.Cursor | None = None
        try:
            with Watchdog(budget, cancel=conn.interrupt) as watchdog:
                try:
                    cursor = conn.execute(sql)
                    columns = tuple(RawColumn(str(d[0])) for d in cursor.description or ())
                    rows, overflow = fetch_bounded(cursor.fetchmany, max_rows=max_rows)
                except sqlite3.Error as exc:
                    failure: sqlite3.Error | None = exc
                else:
                    failure = None
            if failure is not None:
                if deadline.expired or watchdog.fired:
                    raise WardedError(
                        ErrorCode.TIMEOUT,
                        f"Source '{self.name}' cancelled the statement after {budget:g} s.",
                        details={"source": self.name, "timeout_s": budget},
                    ) from None
                raise self._error(failure) from None
        finally:
            if cursor is not None:
                cursor.close()
            conn.set_progress_handler(None, 0)
            self._release(conn)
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
        while True:
            try:
                conn = self._idle.get_nowait()
            except queue.Empty:
                break
            conn.close()
