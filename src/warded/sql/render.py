"""Regenerate SQL for a backend from an AST. Owner: WP-2."""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import ErrorLevel, ParseError, TokenError, UnsupportedError

from warded.errors import ErrorCode, WardedError
from warded.sql.dialects import profile
from warded.sql.functions import row_generator

__all__ = ["check_rendered", "paginate", "render"]


def render(ast: exp.Expr, *, dialect: str) -> str:
    """Apply the dialect profile's transforms to a copy of ``ast`` (time truncation, hash
    masks, null-safe equality, ...) and generate SQL with comments dropped and
    unsupported constructs raised as UNSUPPORTED_SQL. Never returns caller text. The SQL
    is checked again as the backend will read it (``check_rendered``)."""
    prof = profile(dialect)
    prepared = prof.prepare(ast)
    try:
        # normalize_functions=False keeps helper names exactly as registered
        # (``warded_sha256``); backends treat function names case-insensitively.
        sql = prepared.sql(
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
    check_rendered(sql, dialect=prof.name)
    return sql


def check_rendered(sql: str, *, dialect: str) -> None:
    """Refuse rendered backend SQL that holds a table function or a row generator
    (FUNCTION_DENIED). The guard checked the caller's SQL; rendering for another dialect
    can expand an allowed-looking function into one (SQLGlot renders ``zipf`` for DuckDB
    as a ``RANGE`` subquery), so the text the backend will run is parsed and checked
    again. SQL that cannot be read back is refused (UNSUPPORTED_SQL)."""
    try:
        trees = sqlglot.parse(sql, read=dialect)
    except (ParseError, TokenError):
        raise WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            f"The query could not be rendered safely for {dialect}.",
            details={"construct": "rendered_sql", "dialect": dialect},
        ) from None
    for tree in trees:
        if tree is None:
            continue
        for node in tree.walk():
            found = row_generator(node)
            if found is not None:
                raise WardedError(
                    ErrorCode.FUNCTION_DENIED,
                    f"The query renders to the row generator '{found}' for {dialect}.",
                    hint="Remove the function that expands into it.",
                    details={"function": found, "dialect": dialect},
                )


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
