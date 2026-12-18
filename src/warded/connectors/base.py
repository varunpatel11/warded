"""Helpers shared by connectors. Owner: WP-1."""

from __future__ import annotations

import logging
import re
import secrets
import threading
from collections.abc import Callable
from fnmatch import fnmatchcase
from typing import Final

from pydantic import JsonValue

from warded.errors import ErrorCode, WardedError
from warded.ir import IntrospectionScope
from warded.types import DataType

__all__ = [
    "Watchdog",
    "backend_error_class",
    "classify_backend_error",
    "fetch_bounded",
    "first_line",
    "native_to_data_type",
    "scope_allows",
]

_log = logging.getLogger(__name__)

# --------------------------------------------------------------------------- types

_INTEGER: Final = frozenset(
    {
        "INT", "INTEGER", "BIGINT", "SMALLINT", "TINYINT", "MEDIUMINT", "HUGEINT", "UHUGEINT",
        "UBIGINT", "UINTEGER", "USMALLINT", "UTINYINT", "INT1", "INT2", "INT4", "INT8",
        "INT16", "INT32", "INT64", "INT128", "SERIAL", "BIGSERIAL", "SMALLSERIAL", "SERIAL4",
        "SERIAL8", "SERIAL2", "BYTEINT", "LONG", "SHORT", "SIGNED", "UNSIGNED", "OID",
    }
)  # fmt: skip
_DECIMAL: Final = frozenset({"DECIMAL", "NUMERIC", "NUMBER", "BIGNUMERIC", "MONEY", "DEC", "FIXED"})
_FLOAT: Final = frozenset(
    {"REAL", "FLOAT", "DOUBLE", "DOUBLE PRECISION", "FLOAT4", "FLOAT8", "FLOAT64", "FLOAT32"}
)
_BOOLEAN: Final = frozenset({"BOOL", "BOOLEAN", "LOGICAL"})
_STRING: Final = frozenset(
    {
        "TEXT", "VARCHAR", "CHAR", "CHARACTER", "CHARACTER VARYING", "STRING", "NVARCHAR",
        "NCHAR", "BPCHAR", "CLOB", "CITEXT", "NAME", "UUID", "ENUM", "TINYTEXT", "MEDIUMTEXT",
        "LONGTEXT", "NTEXT", "VARCHAR2", "NVARCHAR2", "SET",
    }
)  # fmt: skip
_DATE: Final = frozenset({"DATE"})
_TIME: Final = frozenset({"TIME", "TIME WITHOUT TIME ZONE", "TIMETZ", "TIME WITH TIME ZONE"})
_DATETIME: Final = frozenset(
    {
        "DATETIME", "TIMESTAMP", "TIMESTAMP WITHOUT TIME ZONE", "TIMESTAMP_NTZ", "TIMESTAMP_S",
        "TIMESTAMP_MS", "TIMESTAMP_NS", "TIMESTAMP_US", "DATETIME2", "SMALLDATETIME",
    }
)  # fmt: skip
_DATETIME_TZ: Final = frozenset(
    {
        "TIMESTAMPTZ", "TIMESTAMP WITH TIME ZONE", "TIMESTAMP_TZ", "TIMESTAMP_LTZ",
        "DATETIMEOFFSET", "TIMESTAMP WITH LOCAL TIME ZONE",
    }
)  # fmt: skip

_PARAMS = re.compile(r"\s*\([^)]*\)")
_SPACES = re.compile(r"\s+")
_DECIMAL_SCALE = re.compile(r"\(\s*\d+\s*(?:,\s*(\d+)\s*)?\)")


def _sqlite_affinity(upper: str) -> DataType:
    """SQLite's declared-type affinity rules (https://sqlite.org/datatype3.html 3.1)."""
    if "INT" in upper:
        return DataType.INTEGER
    if any(k in upper for k in ("CHAR", "CLOB", "TEXT")):
        return DataType.STRING
    if upper == "" or "BLOB" in upper:
        return DataType.OPAQUE
    if any(k in upper for k in ("REAL", "FLOA", "DOUB")):
        return DataType.FLOAT
    if "BOOL" in upper:
        return DataType.BOOLEAN
    if any(k in upper for k in ("DATE", "TIME")):
        # SQLite has no date type: values come back as text. A model field may declare one.
        return DataType.STRING
    return DataType.DECIMAL  # NUMERIC affinity


def native_to_data_type(native_type: str, *, dialect: str) -> DataType:
    """Map a backend type name (e.g. ``DECIMAL(12,2)``, ``TEXT``, ``TIMESTAMP WITH TIME
    ZONE``) to a logical ``DataType``. Unknown types map to ``OPAQUE``. SQLite text
    dates stay ``String`` unless a model field declares a datatype."""
    upper = _SPACES.sub(" ", native_type.strip().upper())
    if dialect == "sqlite":
        return _sqlite_affinity(upper)
    if dialect == "mysql" and upper.startswith("TINYINT(1)"):
        return DataType.BOOLEAN
    base = _SPACES.sub(" ", _PARAMS.sub("", upper)).strip()
    if base.endswith("[]") or base.startswith(("ARRAY", "STRUCT", "MAP", "LIST", "UNION")):
        return DataType.OPAQUE
    base = base.removesuffix(" UNSIGNED").removesuffix(" SIGNED").removesuffix(" ZEROFILL")
    if dialect == "bigquery" and base == "TIMESTAMP":
        return DataType.DATETIME_TZ  # BigQuery TIMESTAMP is an absolute point in time
    if dialect == "snowflake" and base in ("NUMBER", "NUMERIC", "DECIMAL"):
        match = _DECIMAL_SCALE.search(upper)
        if match is None or match.group(1) in (None, "0"):
            return DataType.INTEGER  # Snowflake integers are NUMBER(38,0)
    for names, data_type in (
        (_INTEGER, DataType.INTEGER),
        (_DECIMAL, DataType.DECIMAL),
        (_FLOAT, DataType.FLOAT),
        (_BOOLEAN, DataType.BOOLEAN),
        (_STRING, DataType.STRING),
        (_DATE, DataType.DATE),
        (_TIME, DataType.TIME),
        (_DATETIME, DataType.DATETIME),
        (_DATETIME_TZ, DataType.DATETIME_TZ),
    ):
        if base in names:
            return data_type
    return DataType.OPAQUE


# --------------------------------------------------------------------------- scope


def scope_allows(scope: IntrospectionScope, schema: str, name: str) -> bool:
    """Apply ``expose`` to one backend object: schema list, then include/exclude globs on
    ``schema.name`` (case-sensitive, ``fnmatch`` syntax)."""
    if scope.schemas is not None and schema not in scope.schemas:
        return False
    key = f"{schema}.{name}"
    if not any(fnmatchcase(key, pat) for pat in scope.include):
        return False
    return not any(fnmatchcase(key, pat) for pat in scope.exclude)


# --------------------------------------------------------------------------- fetching


def fetch_bounded(
    fetchmany: Callable[[int], list[tuple[object, ...]]], *, max_rows: int, batch: int = 500
) -> tuple[list[tuple[object, ...]], bool]:
    """Fetch at most ``max_rows`` rows plus one probe row. Returns ``(rows, overflow)``.
    Never materialises more than ``max_rows + 1`` rows."""
    if max_rows < 0:
        raise ValueError("max_rows must be >= 0")
    wanted = max_rows + 1
    rows: list[tuple[object, ...]] = []
    while len(rows) < wanted:
        chunk = fetchmany(min(max(batch, 1), wanted - len(rows)))
        if not chunk:
            break
        rows.extend(tuple(r) for r in chunk[: wanted - len(rows)])
    overflow = len(rows) > max_rows
    return rows[:max_rows], overflow


# --------------------------------------------------------------------------- errors

_URL = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://\S+")
_SECRET_KV = re.compile(
    r"(?i)\b(password|passwd|pwd|token|access_token|secret|api_key|private_key)\s*[=:]\s*\S+"
)
_TIMEOUT_MARKERS: Final = (
    "interrupted",  # SQLite 'interrupted', DuckDB 'INTERRUPT Error: Interrupted!'
    "statement timeout",  # Postgres: canceling statement due to statement timeout
    "maximum statement execution time exceeded",  # MySQL 3024
    "query timed out",
    "statement timed out",
    "statement_timeout",
)
_TOO_LARGE_MARKERS: Final = (
    "out of memory",
    "string or blob too big",
    "memory limit",
    "could not allocate",
    "bytes billed",  # BigQuery maximum_bytes_billed
)
_UNAVAILABLE_MARKERS: Final = (
    "unable to open database file",
    "could not connect",
    "connection refused",
    "connection reset",
    "connection timed out",
    "server closed the connection",
    "could not translate host name",
    "name or service not known",
    "can't connect",
    "lost connection",
    "gone away",
    "database is locked",
    "could not set lock",
    "no such file or directory",
    "is not a database",
    "connection is closed",
    "terminating connection",
)


def first_line(text: str) -> str:
    """First non-empty line of a backend message, with URLs and secrets removed."""
    line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    line = _URL.sub("<url>", line)
    line = _SECRET_KV.sub(lambda m: f"{m.group(1)}=<redacted>", line)
    return line[:500]


def _unwrap(exc: BaseException) -> BaseException:
    """SQLAlchemy wraps DBAPI errors in ``DBAPIError.orig``; classify the driver error."""
    orig = getattr(exc, "orig", None)
    return orig if isinstance(orig, BaseException) else exc


def _class_names(exc: BaseException) -> set[str]:
    return {c.__name__.lower() for c in type(exc).__mro__}


_ERROR_CLASSES: Final = (
    # (class, exception class names, message markers), checked in order
    ("syntax", {"parserexception", "syntaxerror"}, ("syntax error", "parser error")),
    (
        "conversion",
        {"conversionexception", "invalidinputexception", "outofrangeexception", "dataerror"},
        ("could not convert", "conversion error", "invalid input", "out of range"),
    ),
    (
        "binder",
        {"binderexception", "catalogexception", "programmingerror"},
        ("no such", "does not exist", "not found", "binder error", "catalog error"),
    ),
    ("permission", {"permissionexception"}, ("permission", "not authorized", "not allowed")),
)


def backend_error_class(exc: BaseException) -> str:
    """A coarse, value-free class of a backend error: syntax, conversion, binder,
    permission or backend. Callers see this class, never the backend's text."""
    inner = _unwrap(exc)
    names = _class_names(inner) | _class_names(exc)
    low = str(inner).lower()
    for name, classes, markers in _ERROR_CLASSES:
        if classes & names or any(m in low for m in markers):
            return name
    return "backend"


def classify_backend_error(exc: BaseException, *, source: str, dialect: str) -> WardedError:
    """Translate a driver exception into TIMEOUT, SOURCE_UNAVAILABLE, RESULT_TOO_LARGE or
    SOURCE_ERROR.

    The caller never sees the backend's text: it can quote data values (conversion
    errors), name objects the catalog hides ("did you mean ..."), or reveal facts about
    the host (which files exist). The message names the source and a coarse error class
    (``details.error_class``) and carries an ``error_id``. The server log gets the same
    facts at WARNING level; the backend's first line (URLs and secrets removed) is logged
    only at DEBUG level (``warded --debug``), because in CLI and MCP stdio mode the log
    is the operator's console, which may be the very person the text is hidden from."""
    if isinstance(exc, WardedError):
        return exc
    inner = _unwrap(exc)
    names = _class_names(inner) | _class_names(exc)
    text = first_line(str(inner)) or type(inner).__name__
    low = text.lower()
    error_id = secrets.token_hex(6)
    details: dict[str, JsonValue] = {"source": source, "dialect": dialect, "error_id": error_id}

    if {"interruptexception", "querycanceled", "timeouterror"} & names or any(
        m in low for m in _TIMEOUT_MARKERS
    ):
        code, msg = ErrorCode.TIMEOUT, f"Source '{source}' cancelled the statement (time limit)."
    elif {"outofmemoryexception", "memoryerror"} & names or any(
        m in low for m in _TOO_LARGE_MARKERS
    ):
        code, msg = ErrorCode.RESULT_TOO_LARGE, f"Source '{source}' ran out of room for the result."
    elif (
        bool({"connectionexception", "interfaceerror", "ioexception"} & names)
        or getattr(exc, "connection_invalidated", False)
        or any(m in low for m in _UNAVAILABLE_MARKERS)
    ):
        code, msg = ErrorCode.SOURCE_UNAVAILABLE, f"Source '{source}' is unavailable."
    else:
        error_class = backend_error_class(exc)
        details["error_class"] = error_class
        code = ErrorCode.SOURCE_ERROR
        msg = f"Source '{source}' rejected the generated statement ({error_class} error)."
    _log.warning(
        "source %s: %s (error_id=%s, class=%s)",
        source,
        code,
        error_id,
        details.get("error_class", "-"),
    )
    _log.debug("source %s: backend message (error_id=%s): %s", source, error_id, text)
    return WardedError(code, msg, details=details)


# --------------------------------------------------------------------------- watchdog


class Watchdog:
    """Calls ``cancel`` once if the guarded block outlives ``timeout_s``.

    Usage::

        with Watchdog(timeout_s, cancel=conn.interrupt) as wd:
            cursor.execute(sql)
        if wd.fired: raise WardedError(ErrorCode.TIMEOUT, ...)

    ``cancel`` runs under a lock that ``__exit__`` also takes, so it never runs after the
    block has left: it cannot interrupt the connection's next statement.
    """

    def __init__(self, timeout_s: float, *, cancel: Callable[[], object]) -> None:
        self._timeout_s = max(0.0, float(timeout_s))
        self._cancel = cancel
        self._lock = threading.Lock()
        self._fired = False
        self._done = False
        self._timer: threading.Timer | None = None

    @property
    def fired(self) -> bool:
        with self._lock:
            return self._fired

    def _fire(self) -> None:
        with self._lock:
            if self._done:
                return
            self._fired = True
            try:
                self._cancel()
            except Exception:  # best effort: the backend's own timeout still applies
                _log.warning("watchdog cancel failed", exc_info=True)

    def __enter__(self) -> Watchdog:
        timer = threading.Timer(self._timeout_s, self._fire)
        timer.daemon = True
        self._timer = timer
        timer.start()
        return self

    def __exit__(self, *exc: object) -> None:
        with self._lock:
            self._done = True
        if self._timer is not None:
            self._timer.cancel()
