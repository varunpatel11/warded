"""Regenerate SQL for a backend from an AST. Owner: WP-2."""

from __future__ import annotations

from sqlglot import exp

__all__ = ["paginate", "render"]


def render(ast: exp.Expr, *, dialect: str) -> str:
    """Apply the dialect profile's transforms to a copy of ``ast`` (time truncation, hash
    masks, null-safe equality, ...) and generate SQL with comments dropped and
    unsupported constructs raised as UNSUPPORTED_SQL. Never returns caller text."""
    raise NotImplementedError("WP-2: render")


def paginate(query: exp.Expr, *, page_size: int, offset: int, max_rows: int) -> exp.Expr:
    """Return a copy of ``query`` that fetches one page plus a probe row.

    Sets LIMIT/OFFSET on the outermost query so its ORDER BY still applies. With a user
    LIMIT ``L``: fetch ``min(L - offset, page_size + 1)`` rows (none if that is <= 0).
    Never fetch past ``max_rows + 1`` (the probe row reveals truncation)."""
    raise NotImplementedError("WP-2: paginate")
