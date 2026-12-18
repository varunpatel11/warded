"""In-process TTL cache for fragment results. Owner: WP-5.

Off when ``limits.cache_ttl_s`` is 0. Entries over ``cache_max_entry_bytes`` are not
stored (the query still succeeds). Thread-safe; LRU eviction beyond ``max_entries``.

Keys are computed by the executor from the source, the rendered governed SQL and the
config version; the cache never sees identities. Stored rows are copied on the way in
and out, so a caller mutating a result list cannot poison the cache.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date, datetime
from datetime import time as dtime
from decimal import Decimal

from warded.ir import FetchResult, RawColumn

__all__ = ["TtlCache", "estimate_bytes"]

_SMALL_VALUE_BYTES = 16


def _value_bytes(value: object) -> int:
    if value is None or isinstance(value, bool | int | float):
        return 8
    if isinstance(value, str):
        return len(value.encode("utf-8", "surrogatepass")) + 8
    if isinstance(value, bytes | bytearray | memoryview):
        return len(value) + 8
    if isinstance(value, Decimal | date | datetime | dtime):
        return _SMALL_VALUE_BYTES * 2
    if isinstance(value, list | tuple):
        return 8 + sum(_value_bytes(v) for v in value)
    if isinstance(value, dict):
        return 8 + sum(_value_bytes(k) + _value_bytes(v) for k, v in value.items())
    return len(str(value)) + 8


def estimate_bytes(result: FetchResult) -> int:
    """Approximate in-memory payload size of a fetch result (values only)."""
    total = sum(len(c.name) + len(c.native_type) for c in result.columns)
    for row in result.rows:
        total += 8
        for value in row:
            total += _value_bytes(value)
    return total


@dataclass(frozen=True, slots=True)
class _Entry:
    columns: tuple[RawColumn, ...]
    rows: tuple[tuple[object, ...], ...]
    overflow: bool
    elapsed_ms: float
    stored_at: float


class TtlCache:
    """Implements ``warded.interfaces.ResultCache``."""

    def __init__(self, *, ttl_s: float, max_entry_bytes: int, max_entries: int = 512) -> None:
        self._ttl_s = float(ttl_s)
        self._max_entry_bytes = int(max_entry_bytes)
        self._max_entries = max(1, int(max_entries))
        self._entries: OrderedDict[str, _Entry] = OrderedDict()
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return self._ttl_s > 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, key: str) -> tuple[FetchResult, float] | None:
        if not self.enabled:
            return None
        now = time.monotonic()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            age = now - entry.stored_at
            if age >= self._ttl_s:
                del self._entries[key]
                return None
            self._entries.move_to_end(key)
        result = FetchResult(
            columns=entry.columns,
            rows=list(entry.rows),
            overflow=entry.overflow,
            elapsed_ms=entry.elapsed_ms,
        )
        return result, max(0.0, age)

    def put(self, key: str, value: FetchResult) -> None:
        if not self.enabled or estimate_bytes(value) > self._max_entry_bytes:
            return
        entry = _Entry(
            columns=tuple(value.columns),
            rows=tuple(tuple(r) for r in value.rows),
            overflow=value.overflow,
            elapsed_ms=value.elapsed_ms,
            stored_at=time.monotonic(),
        )
        with self._lock:
            self._entries[key] = entry
            self._entries.move_to_end(key)
            self._evict(time.monotonic())

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def _evict(self, now: float) -> None:
        expired = [k for k, e in self._entries.items() if now - e.stored_at >= self._ttl_s]
        for k in expired:
            del self._entries[k]
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
