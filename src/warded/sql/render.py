"""Regenerate SQL for a backend from an AST. Owner: WP-2."""

from __future__ import annotations

from sqlglot import exp
from sqlglot.errors import ErrorLevel, UnsupportedError

from warded.errors import ErrorCode, WardedError
from warded.sql.dialects import profile

__all__ = ["paginate", "render"]


def render(ast: exp.Expr, *, dialect: str) -> str:
    """Apply the dialect profile's transforms to a copy of ``ast`` (time truncation, hash
    masks, null-safe equality, ...) and generate SQL with comments dropped and
    unsupported constructs raised as UNSUPPORTED_SQL. Never returns caller text."""
    prof = profile(dialect)
    prepared = prof.prepare(ast)
    try:
        # normalize_functions=False keeps helper names exactly as registered
        # (``warded_sha256``); backends treat function names case-insensitively.
        return prepared.sql(
            dialect=prof.name,
            comments=False,
            unsupported_level=ErrorLevel.RAISE,
            normalize_functions=False,
        )
    except UnsupportedError as error:
        raise WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            f"The query uses a construct {dialect} cannot run.",
            details={"construct": str(error).splitlines()[0][:200], "dialect": dialect},
        ) from None


def _int_value(node: exp.Expr | None) -> int | None:
    if isinstance(node, exp.Limit):
        node = node.expression
    elif isinstance(node, exp.Fetch):
        node = node.args.get("count")
    elif isinstance(node, exp.Offset):
        node = node.expression
    if isinstance(node, exp.Literal) and not node.is_string and node.this.isdigit():
        return int(node.this)
    return None


def paginate(query: exp.Expr, *, page_size: int, offset: int, max_rows: int) -> exp.Expr:
    """Return a copy of ``query`` that fetches one page plus a probe row.

    Sets LIMIT/OFFSET on the outermost query so its ORDER BY still applies. With a user
    LIMIT ``L``: fetch ``min(L - offset, page_size + 1)`` rows (none if that is <= 0).
    Never fetch past ``max_rows + 1`` (the probe row reveals truncation)."""
    if not isinstance(query, exp.Query):
        raise WardedError(ErrorCode.INTERNAL_ERROR, "only queries can be paginated")
    if page_size < 1 or offset < 0 or max_rows < 0:
        raise WardedError(ErrorCode.INTERNAL_ERROR, "invalid page specification")
    tree = query.copy()

    limit_node = tree.args.get("limit")
    user_limit = _int_value(limit_node) if limit_node is not None else None
    if limit_node is not None and user_limit is None:
        raise WardedError(ErrorCode.LIMIT_EXCEEDED, "LIMIT must be an integer literal.")
    offset_node = tree.args.get("offset")
    user_offset = _int_value(offset_node) if offset_node is not None else 0
    if user_offset is None:
        raise WardedError(ErrorCode.LIMIT_EXCEEDED, "OFFSET must be an integer literal.")

    fetch = page_size + 1
    if user_limit is not None:
        fetch = min(fetch, user_limit - offset)
    fetch = min(fetch, max_rows + 1 - offset)
    fetch = max(fetch, 0)

    tree.set("limit", None)
    tree.set("offset", None)
    total_offset = user_offset + offset
    paged = tree.limit(fetch, copy=False)
    if total_offset:
        paged = paged.offset(total_offset, copy=False)
    return paged
