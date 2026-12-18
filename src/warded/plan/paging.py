"""Page arithmetic shared by the planner, the executor and the shaper. Owner: WP-5.

A page fetches ``take`` rows plus one probe row. The probe row means "more rows exist";
whether that is ``has_more`` (another page within ``max_rows``) or ``truncated`` (rows
beyond ``max_rows``, never returned) depends on where the page ends.
"""

from __future__ import annotations

from warded.ir import PageSpec

__all__ = ["page_flags", "page_take"]


def page_take(page: PageSpec) -> int:
    """Rows this page may return: bounded by the page size, ``max_rows`` and a caller
    LIMIT. Never negative."""
    take = min(page.page_size, page.max_rows - page.offset)
    if page.user_limit is not None:
        take = min(take, page.user_limit - page.offset)
    return max(0, take)


def page_flags(page: PageSpec, *, returned: int, overflow: bool) -> tuple[bool, bool]:
    """``(has_more, truncated)`` for a page that returned ``returned`` rows and saw a
    probe row (``overflow``) or not."""
    if not overflow:
        return False, False
    end = page.offset + returned
    if page.user_limit is not None and end >= page.user_limit:
        return False, False  # the caller's own LIMIT ends the result: not a truncation
    if end >= page.max_rows:
        return False, True
    return True, False
