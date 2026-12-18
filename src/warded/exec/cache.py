"""In-process TTL cache for fragment results. Owner: WP-5.

Off when ``limits.cache_ttl_s`` is 0. Entries over ``cache_max_entry_bytes`` are not
stored (the query still succeeds). Thread-safe; LRU eviction beyond ``max_entries``.
"""

from __future__ import annotations

from warded.ir import FetchResult

__all__ = ["TtlCache"]


class TtlCache:
    """Implements ``warded.interfaces.ResultCache``."""

    def __init__(self, *, ttl_s: float, max_entry_bytes: int, max_entries: int = 512) -> None:
        raise NotImplementedError("WP-5: TtlCache")

    def get(self, key: str) -> tuple[FetchResult, float] | None:
        raise NotImplementedError("WP-5: TtlCache.get")

    def put(self, key: str, value: FetchResult) -> None:
        raise NotImplementedError("WP-5: TtlCache.put")
