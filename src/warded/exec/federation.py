"""The hub-side engine for cross-source plans: an in-memory DuckDB per query. Owner: WP-5.

Configuration before any data is loaded: ``enable_external_access = false``,
``autoload_known_extensions = false``, ``memory_limit`` and ``threads`` from
``federation``, spilling confined to ``<spill_dir>/federation-<id>`` and
``limits.max_spill_mb`` in a sandbox worker and off elsewhere (never DuckDB's default
``.tmp`` in the working directory), then ``lock_configuration = true``. Fragment rows are
loaded as tables
named by fragment id with column types from the governed output (bulk insert; use
Arrow when ``pyarrow`` is importable). Memory exhaustion raises RESULT_TOO_LARGE; a
watchdog interrupt raises TIMEOUT. The engine is closed after every query.

Loading uses batched multi-row ``INSERT ... VALUES`` with bound parameters (values are
never formatted into SQL text). Declared types are used when every value fits them;
otherwise (``Opaque`` columns, SQLite's dynamic typing) the type is inferred from the
values, falling back to VARCHAR for mixed columns.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from collections.abc import Sequence
from datetime import date, datetime
from datetime import time as dtime
from decimal import Decimal
from pathlib import Path
from typing import Final

import duckdb
from pydantic import JsonValue

from warded.config.models import FederationConfig
from warded.connectors.base import backend_error_class
from warded.connectors.duckdb_conn import spill_settings
from warded.errors import ErrorCode, WardedError
from warded.ir import FetchResult, RawColumn
from warded.types import DataType

_log = logging.getLogger(__name__)

__all__ = ["FederationEngine", "duckdb_type_for"]

_TABLE_NAME: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
_DECIMAL_NATIVE: Final = re.compile(
    r"^\s*(?:DECIMAL|NUMERIC)\s*\(\s*(\d+)\s*,\s*(\d+)\s*\)\s*$", re.I
)
_MAX_PARAMS_PER_INSERT: Final = 2_000
_INT64_MIN, _INT64_MAX = -(2**63), 2**63 - 1

_DECLARED: Final[dict[DataType, str]] = {
    DataType.STRING: "VARCHAR",
    DataType.INTEGER: "BIGINT",
    DataType.FLOAT: "DOUBLE",
    DataType.BOOLEAN: "BOOLEAN",
    DataType.DATE: "DATE",
    DataType.TIME: "TIME",
    DataType.DATETIME: "TIMESTAMP",
    DataType.DATETIME_TZ: "TIMESTAMPTZ",
}


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _engine_error(exc: BaseException, what: str, *, fragment: str | None = None) -> WardedError:
    """SOURCE_ERROR for an engine failure, without the engine's text (it can quote data
    values): a coarse error class and an error id. The log line carries the same; the
    engine's text is logged only at DEBUG level (``warded --debug``)."""
    error_id = uuid.uuid4().hex[:12]
    details: dict[str, JsonValue] = {
        "source": "federation",
        "error_class": backend_error_class(exc),
        "error_id": error_id,
    }
    if fragment is not None:
        details["fragment"] = fragment
    _log.warning(
        "federation engine %s (error_id=%s, class=%s)", what, error_id, details["error_class"]
    )
    _log.debug("federation engine message (error_id=%s): %s", error_id, _first_line(exc))
    return WardedError(
        ErrorCode.SOURCE_ERROR,
        f"The federation engine {what} ({details['error_class']} error).",
        details=details,
    )


def _first_line(exc: BaseException) -> str:
    text = str(exc).strip().splitlines()
    return text[0][:500] if text else type(exc).__name__


def _category(value: object) -> str:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int" if _INT64_MIN <= value <= _INT64_MAX else "bigint"
    if isinstance(value, float):
        return "float"
    if isinstance(value, Decimal):
        return "decimal" if value.is_finite() else "float"
    if isinstance(value, datetime):
        return "datetime_tz" if value.tzinfo is not None else "datetime"
    if isinstance(value, date):
        return "date"
    if isinstance(value, dtime):
        return "time"
    if isinstance(value, bytes | bytearray | memoryview):
        return "bytes"
    if isinstance(value, str):
        return "str"
    if isinstance(value, uuid.UUID):
        return "uuid"
    return "other"


_COMPATIBLE: Final[dict[str, frozenset[str]]] = {
    "VARCHAR": frozenset({"str"}),
    "BIGINT": frozenset({"int"}),
    "DOUBLE": frozenset({"int", "float", "decimal"}),
    "BOOLEAN": frozenset({"bool", "int"}),
    "DATE": frozenset({"date", "str"}),
    "TIME": frozenset({"time", "str"}),
    "TIMESTAMP": frozenset({"datetime", "date", "str"}),
    "TIMESTAMPTZ": frozenset({"datetime_tz", "datetime", "str"}),
    "DECIMAL": frozenset({"int", "decimal"}),
}


def _decimal_type(values: Sequence[object]) -> str:
    """Smallest DECIMAL(p, s) holding every int/Decimal value, or DOUBLE beyond p=38."""
    int_digits, scale = 1, 0
    for v in values:
        if isinstance(v, Decimal):
            d = v
        elif isinstance(v, int):
            d = Decimal(v)
        else:
            continue
        _, digits, exponent = d.as_tuple()
        if not isinstance(exponent, int):
            continue
        scale = max(scale, -exponent)
        int_digits = max(int_digits, len(digits) + exponent)
    precision = int_digits + scale
    if precision > 38:
        return "DOUBLE"
    return f"DECIMAL({max(precision, 1)},{scale})"


def _infer(categories: set[str], values: Sequence[object]) -> str:
    if not categories:
        return "VARCHAR"
    single = {
        frozenset({"bool"}): "BOOLEAN",
        frozenset({"int"}): "BIGINT",
        frozenset({"bigint"}): "HUGEINT",
        frozenset({"int", "bigint"}): "HUGEINT",
        frozenset({"float"}): "DOUBLE",
        frozenset({"int", "float"}): "DOUBLE",
        frozenset({"decimal", "float"}): "DOUBLE",
        frozenset({"int", "decimal", "float"}): "DOUBLE",
        frozenset({"date"}): "DATE",
        frozenset({"datetime"}): "TIMESTAMP",
        frozenset({"date", "datetime"}): "TIMESTAMP",
        frozenset({"datetime_tz"}): "TIMESTAMPTZ",
        frozenset({"time"}): "TIME",
        frozenset({"bytes"}): "BLOB",
        frozenset({"str"}): "VARCHAR",
        frozenset({"uuid"}): "UUID",
    }
    key = frozenset(categories)
    if key in single:
        return single[key]
    if key <= {"int", "decimal"}:
        return _decimal_type([v for v in values if v is not None])
    return "VARCHAR"  # mixed or unknown: values are loaded as text


def duckdb_type_for(data_type: DataType, native_type: str, values: Sequence[object]) -> str:
    """The DuckDB column type used to load one fragment column."""
    present = [v for v in values if v is not None]
    categories = {_category(v) for v in present}
    if data_type is DataType.DECIMAL:
        match = _DECIMAL_NATIVE.match(native_type or "")
        if categories <= _COMPATIBLE["DECIMAL"]:
            if match and int(match.group(1)) <= 38:
                return f"DECIMAL({match.group(1)},{match.group(2)})"
            return _decimal_type(present) if present else "DOUBLE"
        return _infer(categories, present)
    declared = _DECLARED.get(data_type)
    if declared is not None and categories <= _COMPATIBLE[declared]:
        return declared
    return _infer(categories, present)


def _coerce_text(value: object) -> object:
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).hex()
    return str(value)


class FederationEngine:
    """One in-memory, locked-down DuckDB for one cross-source query. Not shared.
    ``spill_dir`` is a sandbox worker's private directory (None: spilling off)."""

    def __init__(
        self,
        config: FederationConfig,
        *,
        spill_dir: Path | None = None,
        max_spill_mb: int = 0,
    ) -> None:
        self._closed = False
        spill = spill_dir / f"federation-{uuid.uuid4().hex[:12]}" if spill_dir else None
        try:
            self._con = duckdb.connect(
                ":memory:",
                config={
                    "enable_external_access": False,
                    "autoload_known_extensions": False,
                    "autoinstall_known_extensions": False,
                    "allow_community_extensions": False,
                    "memory_limit": f"{int(config.memory_limit_mb)}MB",
                    "threads": int(config.threads),
                    **spill_settings(spill, max_spill_mb),
                },
            )
            self._con.execute("SET lock_configuration = true")
        except duckdb.Error as exc:  # pragma: no cover - configuration is static
            raise WardedError(ErrorCode.INTERNAL_ERROR, _first_line(exc)) from exc
        self._tables: set[str] = set()

    # ------------------------------------------------------------------ loading

    def load(
        self,
        table: str,
        columns: Sequence[tuple[RawColumn, DataType]],
        rows: Sequence[tuple[object, ...]],
    ) -> None:
        self._check_open()
        if not _TABLE_NAME.match(table) or table.lower() in self._tables:
            raise WardedError(ErrorCode.INTERNAL_ERROR, f"invalid fragment table name {table!r}")
        if not columns:
            raise WardedError(ErrorCode.INTERNAL_ERROR, f"fragment {table} has no columns")
        width = len(columns)
        if any(len(r) != width for r in rows):
            raise WardedError(ErrorCode.INTERNAL_ERROR, f"fragment {table} has ragged rows")
        types: list[str] = []
        for i, (col, dtype) in enumerate(columns):
            types.append(duckdb_type_for(dtype, col.native_type, [r[i] for r in rows]))
        text_cols = [i for i, t in enumerate(types) if t == "VARCHAR"]
        ddl = ", ".join(f"{_quote(c.name)} {t}" for (c, _), t in zip(columns, types, strict=True))
        batch = max(1, _MAX_PARAMS_PER_INSERT // width)
        placeholder = "(" + ", ".join("?" for _ in range(width)) + ")"
        try:
            self._con.execute(f"CREATE TABLE {_quote(table)} ({ddl})")
            for start in range(0, len(rows), batch):
                chunk = rows[start : start + batch]
                params: list[object] = []
                for row in chunk:
                    if text_cols:
                        values = list(row)
                        for i in text_cols:
                            values[i] = _coerce_text(values[i])
                        params.extend(values)
                    else:
                        params.extend(row)
                values_sql = ", ".join(placeholder for _ in chunk)
                self._con.execute(f"INSERT INTO {_quote(table)} VALUES {values_sql}", params)  # noqa: S608 - placeholders only
        except duckdb.OutOfMemoryException as exc:
            raise WardedError(
                ErrorCode.RESULT_TOO_LARGE,
                f"Fragment {table} does not fit in the federation memory limit.",
                details={"fragment": table},
            ) from exc
        except duckdb.Error as exc:
            raise _engine_error(exc, f"could not load fragment {table}", fragment=table) from exc
        self._tables.add(table.lower())

    # ------------------------------------------------------------------ running

    def run(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        self._check_open()
        if timeout_s <= 0:
            raise WardedError(ErrorCode.TIMEOUT, details={"source": "federation"})
        fired = threading.Event()

        def _interrupt() -> None:
            fired.set()
            self._con.interrupt()

        watchdog = threading.Timer(timeout_s, _interrupt)
        watchdog.daemon = True
        started = time.monotonic()
        watchdog.start()
        try:
            cursor = self._con.execute(sql)
            description = cursor.description or []
            fetched = cursor.fetchmany(max(0, max_rows) + 1)
        except duckdb.InterruptException as exc:
            raise WardedError(ErrorCode.TIMEOUT, details={"source": "federation"}) from exc
        except duckdb.OutOfMemoryException as exc:
            raise WardedError(
                ErrorCode.RESULT_TOO_LARGE,
                "The cross-source join exceeded the federation memory limit.",
                details={"source": "federation"},
            ) from exc
        except duckdb.Error as exc:
            if fired.is_set():
                raise WardedError(ErrorCode.TIMEOUT, details={"source": "federation"}) from exc
            raise _engine_error(exc, "rejected the cross-source query") from exc
        finally:
            watchdog.cancel()
        overflow = len(fetched) > max_rows
        rows = [tuple(r) for r in fetched[: max(0, max_rows)]]
        columns = tuple(RawColumn(str(d[0]), str(d[1])) for d in description)
        return FetchResult(
            columns=columns,
            rows=rows,
            overflow=overflow,
            elapsed_ms=(time.monotonic() - started) * 1000.0,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._con.close()

    def __enter__(self) -> FederationEngine:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _check_open(self) -> None:
        if self._closed:
            raise WardedError(ErrorCode.INTERNAL_ERROR, "federation engine is closed")
