"""Helpers shared by connectors. Owner: WP-1."""

from __future__ import annotations

from collections.abc import Callable

from warded.errors import WardedError
from warded.types import DataType

__all__ = ["Watchdog", "classify_backend_error", "fetch_bounded", "native_to_data_type"]


def native_to_data_type(native_type: str, *, dialect: str) -> DataType:
    """Map a backend type name (e.g. ``DECIMAL(12,2)``, ``TEXT``, ``TIMESTAMP WITH TIME
    ZONE``) to a logical ``DataType``. Unknown types map to ``OPAQUE``. SQLite text
    dates stay ``String`` unless a model field declares a datatype."""
    raise NotImplementedError("WP-1: native_to_data_type")


def fetch_bounded(
    fetchmany: Callable[[int], list[tuple[object, ...]]], *, max_rows: int, batch: int = 500
) -> tuple[list[tuple[object, ...]], bool]:
    """Fetch at most ``max_rows`` rows plus one probe row. Returns ``(rows, overflow)``.
    Never materialises more than ``max_rows + 1`` rows."""
    raise NotImplementedError("WP-1: fetch_bounded")


def classify_backend_error(exc: BaseException, *, source: str, dialect: str) -> WardedError:
    """Translate a driver exception into TIMEOUT, SOURCE_UNAVAILABLE, RESULT_TOO_LARGE or
    SOURCE_ERROR. The message keeps the backend's first line only; it never includes
    connection strings or credentials."""
    raise NotImplementedError("WP-1: classify_backend_error")


class Watchdog:
    """Calls ``cancel`` once if the guarded block outlives ``timeout_s``.

    Usage::

        with Watchdog(timeout_s, cancel=conn.interrupt) as wd:
            cursor.execute(sql)
        if wd.fired: raise WardedError(ErrorCode.TIMEOUT, ...)
    """

    def __init__(self, timeout_s: float, *, cancel: Callable[[], object]) -> None:
        raise NotImplementedError("WP-1: Watchdog")

    @property
    def fired(self) -> bool:
        raise NotImplementedError("WP-1: Watchdog.fired")

    def __enter__(self) -> Watchdog:
        raise NotImplementedError("WP-1: Watchdog.__enter__")

    def __exit__(self, *exc: object) -> None:
        raise NotImplementedError("WP-1: Watchdog.__exit__")
