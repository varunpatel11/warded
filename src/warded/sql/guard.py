"""The read-only gate: text in, one allow-listed query AST out. Owner: WP-2.

SQLGlot's parser is lenient, so the root type alone proves nothing (a data-modifying
CTE and ``SELECT ... INTO`` both parse to a ``Select`` root; ``CHECKPOINT`` parses to a
bare ``Column``; ``SELECT 1\\nDELETE FROM orders`` parses as one query with an alias).
The guard therefore layers five checks, in this order, and the connectors' read-only
sessions stay as the backstop:

1. **Bytes.** Reject NUL and other C0 control characters except tab, CR and LF
   (PARSE_ERROR). Never apply Unicode normalization: a fullwidth or Greek semicolon is
   not a separator and must fail to parse.
2. **Tokens.** Tokenize with the dialect's SQLGlot tokenizer (strings, quoted
   identifiers, dollar-quoted strings and comments are single tokens).
   - More than one non-empty statement between ``;`` tokens -> MULTI_STATEMENT
     (a trailing ``;`` or comment is fine).
   - The first significant token must start a query: ``SELECT``, ``WITH``, ``FROM``
     (DuckDB FROM-first), ``VALUES`` or ``(``; otherwise WRITE_DENIED.
   - A statement keyword token (DELETE, INSERT, UPDATE, MERGE, DROP, CREATE, ALTER,
     TRUNCATE, ATTACH, DETACH, COPY, PRAGMA, VACUUM, GRANT, REVOKE, SET, CALL, EXECUTE,
     INSTALL, LOAD, EXPORT, IMPORT, USE, BEGIN, COMMIT, ROLLBACK, CHECKPOINT, SUMMARIZE,
     DESCRIBE, SHOW, EXPLAIN, ANALYZE) anywhere else: if step 4 finds the matching node
     it is WRITE_DENIED; if the tree does not account for it (the keyword was swallowed
     as an alias or identifier) it is PARSE_ERROR with a hint to quote identifiers.
3. **Parse.** ``sqlglot.parse(sql, read=dialect)`` with errors raised -> PARSE_ERROR with
   ``Position``; exactly one statement or MULTI_STATEMENT.
4. **Tree walk.** Root must be ``Select``, ``Union``, ``Intersect``, ``Except`` or a
   parenthesised query; anywhere in the tree, any DML/DDL/session/command node, a
   ``Select`` with ``into``, or a locking clause -> WRITE_DENIED. The shape is capped:
   at most ``MAX_CTES`` CTEs, ``MAX_SET_OPERATIONS`` set operations and
   ``MAX_QUERY_BLOCKS`` SELECT and VALUES blocks (LIMIT_EXCEEDED, ``details.limit``
   names which), so later recursive analysis stays within Python's stack; ``COLUMNS(...)``
   is UNSUPPORTED_SQL (it picks columns by pattern at the backend, where binding cannot
   see them), and so is a PIVOT or UNPIVOT statement nested in another query (SQLGlot's
   scope analysis cannot traverse it).
5. **Functions and limits.** Every function must pass ``warded.sql.functions``, a
   default-deny allow-list per dialect (FUNCTION_DENIED with ``details.function``);
   table functions are denied unless allow-listed. Every LIMIT/OFFSET must be a
   non-negative integer literal, and the outermost LIMIT must be <= ``max_rows``
   (LIMIT_EXCEEDED with ``details.max_rows``). Identifiers starting with ``__warded``
   are reserved (PARSE_ERROR). Nesting too deep to analyse (a RecursionError in any
   check) is LIMIT_EXCEEDED with ``details.limit: nesting``.

Implementation notes beyond the five steps:

- A keyword followed by ``(`` is a function call (``replace(...)``, MySQL
  ``insert(...)``), checked by the function allow-list instead of step 2's keyword rule.
- Bind parameters (``?``, ``:name``, ``$1``, ``@@var``) are UNSUPPORTED_SQL: nothing
  binds them, and ``@@`` reads server variables.
- A value the query may build beyond the bounds of ``warded.sql.sizes`` (1,000,000
  characters from literals or 10,000 copies of values read, through any nesting, scope,
  aggregate or recursion), or whose size has no bound, is LIMIT_EXCEEDED:
  ``repeat('x', 2000000000)``, a CTE value repeated in the outer query, a recursive CTE
  that doubles a string, an aggregate of an aggregate. These bounds are defence in
  depth; the resource guarantee is the sandbox (``warded.sandbox``).
- Finally the AST must survive a regeneration round trip: ``sql(ast)`` re-parses to
  exactly one statement that regenerates to the same text (UNSUPPORTED_SQL otherwise).
  What later stages send to a backend is always regenerated from this AST.

The returned AST is the only representation later stages use.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

import sqlglot
from pydantic import JsonValue
from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.errors import ErrorLevel, ParseError, TokenError, UnsupportedError
from sqlglot.tokenizer_core import Token, TokenType

from warded.errors import ErrorCode, Position, WardedError
from warded.sql.dialects import profile
from warded.sql.functions import check_function
from warded.sql.sizes import MAX_DATA_UNITS, MAX_SIZED_ARGUMENT, Oversized, oversized_value
from warded.types import RESERVED_PREFIX

__all__ = [
    "MAX_CTES",
    "MAX_QUERY_BLOCKS",
    "MAX_SET_OPERATIONS",
    "guard_sql",
    "position_at",
    "too_deep",
]

MAX_CTES: Final = 100
"""Most common table expressions a query may define, over every WITH clause. The size
analysis follows a CTE chain recursively; 3,000 chained CTEs exhausted Python's recursion
limit (security review 3)."""

MAX_SET_OPERATIONS: Final = 200
"""Most UNION, INTERSECT and EXCEPT operators a query may hold (SQLGlot nests a chain of
them one level per operator; lineage analysis recursed out at about 1,000)."""

MAX_QUERY_BLOCKS: Final = 256
"""Most SELECT and VALUES blocks (the query, its subqueries, CTE bodies and set-operation
branches). Scope analysis grows faster than linearly with them: 1,000 scalar subqueries
took 30 seconds to analyse."""

_QUERY_START: Final = frozenset(
    {TokenType.SELECT, TokenType.WITH, TokenType.FROM, TokenType.VALUES, TokenType.L_PAREN}
)

STATEMENT_KEYWORDS: Final = frozenset(
    {
        "DELETE", "INSERT", "UPDATE", "MERGE", "DROP", "CREATE", "ALTER", "TRUNCATE",
        "ATTACH", "DETACH", "COPY", "PRAGMA", "VACUUM", "GRANT", "REVOKE", "SET", "CALL",
        "EXECUTE", "INSTALL", "LOAD", "EXPORT", "IMPORT", "USE", "BEGIN", "COMMIT",
        "ROLLBACK", "CHECKPOINT", "SUMMARIZE", "DESCRIBE", "SHOW", "EXPLAIN", "ANALYZE",
    }
)  # fmt: skip
"""Keywords that start a non-query statement. Outside a matching tree node they are
only allowed as function names (followed by ``(``) or when quoted."""

_LITERAL_TOKENS: Final = frozenset(
    t
    for t in (
        getattr(TokenType, name, None)
        for name in (
            "STRING",
            "IDENTIFIER",
            "NATIONAL_STRING",
            "HEREDOC_STRING",
            "RAW_STRING",
            "BIT_STRING",
            "HEX_STRING",
            "BYTE_STRING",
            "UNICODE_STRING",
            "NUMBER",
        )
    )
    if t is not None
)

_WRITE_NODE_NAMES: Final = (
    "Insert",
    "Update",
    "Delete",
    "Merge",
    "Create",
    "Drop",
    "Alter",
    "AlterColumn",
    "TruncateTable",
    "Copy",
    "Command",
    "Pragma",
    "Set",
    "SetItem",
    "Use",
    "Transaction",
    "Commit",
    "Rollback",
    "Describe",
    "Show",
    "Attach",
    "Detach",
    "Install",
    "LoadData",
    "Grant",
    "Revoke",
    "Analyze",
    "Summarize",
    "Cache",
    "Uncache",
    "Refresh",
    "Into",
    "Lock",
    "Kill",
    "Export",
    "Comment",
    "Declare",
    "Execute",
    "Returning",
)
_WRITE_NODES: Final[tuple[type[exp.Expr], ...]] = tuple(
    cls
    for cls in (getattr(exp, name, None) for name in _WRITE_NODE_NAMES)
    if isinstance(cls, type) and issubclass(cls, exp.Expr)
)
_PARAMETER_NODES: Final[tuple[type[exp.Expr], ...]] = tuple(
    cls
    for cls in (getattr(exp, n, None) for n in ("Placeholder", "Parameter", "SessionParameter"))
    if isinstance(cls, type) and issubclass(cls, exp.Expr)
)
_ROOTS: Final = (exp.Select, exp.SetOperation, exp.Subquery)


# =========================================================================== entry point


def guard_sql(sql: str, *, dialect: str, max_rows: int) -> exp.Expr:
    """Validate ``sql`` as exactly one read-only query in ``dialect`` and return its AST.

    Raises PARSE_ERROR, UNSUPPORTED_SQL, MULTI_STATEMENT, WRITE_DENIED, FUNCTION_DENIED or
    LIMIT_EXCEEDED. The acceptance oracle is ``evals/governance/attacks.yaml``: every
    guard-level case must land in its expected family and every ``allowed_controls``
    case must pass.
    """
    profile(dialect)  # CONFIG_INVALID for a dialect the layer does not support
    reader = Dialect.get_or_raise(dialect)

    # 1. bytes
    _check_bytes(sql)

    # 2. tokens
    tokens = _tokenize(sql, reader)
    statements = _split_statements(tokens)
    if not statements:
        raise WardedError(ErrorCode.PARSE_ERROR, "The SQL is empty.", hint="Send one SELECT.")
    if len(statements) > 1:
        second = statements[1][0]
        raise WardedError(
            ErrorCode.MULTI_STATEMENT,
            f"The input holds {len(statements)} statements.",
            position=_token_position(sql, second),
            details={"statements": len(statements)},
        )
    body = statements[0]
    first = body[0]
    if first.token_type not in _QUERY_START:
        raise WardedError(
            ErrorCode.WRITE_DENIED,
            f"'{first.text.upper()}' does not start a read-only query.",
            position=_token_position(sql, first),
            details={"statement": first.text.upper()},
        )

    # 3. parse
    ast = _parse(sql, reader, dialect)

    # 4. tree walk
    ast = _check_root(ast)
    _check_shape(ast)
    _check_tree(ast, sql)
    _check_keywords(body, sql)

    # 5. reserved names, parameters, functions and limits
    _check_reserved(ast, sql)
    _check_parameters(ast)
    try:
        _check_functions(ast, dialect, sql, body)
        _check_limits(ast, max_rows)
        _check_round_trip(ast, reader)
    except RecursionError:
        raise too_deep() from None
    return ast


def too_deep() -> WardedError:
    """LIMIT_EXCEEDED for a query whose nesting exhausts the analysis' recursion (any
    stage maps a ``RecursionError`` on caller SQL to this, never to INTERNAL_ERROR)."""
    return WardedError(
        ErrorCode.LIMIT_EXCEEDED,
        "The query is nested too deeply to analyse.",
        hint="Flatten the query: fewer nested CTEs, subqueries or set operations.",
        details={"limit": "nesting"},
    )


# =========================================================================== positions


def position_at(sql: str, start: int, end: int | None = None) -> Position:
    """1-based line and column of the 0-based offset ``start`` in ``sql``."""
    start = max(0, min(start, len(sql)))
    line = sql.count("\n", 0, start) + 1
    col = start - (sql.rfind("\n", 0, start) + 1) + 1
    return Position(line=line, col=col, start=start, end=end)


def _token_position(sql: str, token: Token) -> Position:
    return position_at(sql, token.start, token.end + 1)


def _find_token(tokens: Sequence[Token], text: str) -> Token | None:
    wanted = text.lower()
    for token in tokens:
        if token.text.lower() == wanted:
            return token
    return None


# =========================================================================== step 1: bytes


def _check_bytes(sql: str) -> None:
    for index, char in enumerate(sql):
        code = ord(char)
        if (code < 0x20 and char not in "\t\r\n") or code == 0x7F:
            raise WardedError(
                ErrorCode.PARSE_ERROR,
                f"The SQL contains the control character U+{code:04X}.",
                hint="Remove control characters; only tab, CR and LF are allowed.",
                position=position_at(sql, index, index + 1),
                details={"character": f"U+{code:04X}"},
            )


# =========================================================================== step 2: tokens


def _tokenize(sql: str, reader: Dialect) -> list[Token]:
    try:
        return list(reader.tokenize(sql))
    except TokenError as error:
        offset = _token_error_offset(error, len(sql))
        raise WardedError(
            ErrorCode.PARSE_ERROR,
            "The SQL could not be tokenized (an unterminated string, identifier or comment?).",
            position=position_at(sql, offset),
        ) from None


def _token_error_offset(error: TokenError, size: int) -> int:
    start = getattr(error, "start", None)
    end = getattr(error, "end", None)
    if isinstance(start, int) and start > 0:
        return start + 50
    if isinstance(end, int) and end < size - 1:
        return max(0, end - 50)
    return max(0, size - 1)


def _split_statements(tokens: Sequence[Token]) -> list[list[Token]]:
    statements: list[list[Token]] = []
    current: list[Token] = []
    for token in tokens:
        if token.token_type == TokenType.SEMICOLON:
            if current:
                statements.append(current)
            current = []
        else:
            current.append(token)
    if current:
        statements.append(current)
    return statements


def _check_keywords(tokens: Sequence[Token], sql: str) -> None:
    """Runs after the tree walk found no statement node: a statement keyword that is
    still present was swallowed as an alias or identifier."""
    for index, token in enumerate(tokens):
        if token.token_type in _LITERAL_TOKENS:
            continue
        word = token.text.upper()
        if word not in STATEMENT_KEYWORDS:
            continue
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if following is not None and following.token_type == TokenType.L_PAREN:
            continue  # a function call; the function allow-list decides
        raise WardedError(
            ErrorCode.PARSE_ERROR,
            f"'{word}' cannot be read unambiguously here; it looks like a second statement"
            " or an unquoted keyword.",
            hint=(
                "Send exactly one SELECT. If it is a column or alias name, quote it,"
                f' for example "{token.text}".'
            ),
            position=_token_position(sql, token),
            details={"keyword": word},
        )


# =========================================================================== step 3: parse


def _parse(sql: str, reader: Dialect, dialect: str) -> exp.Expr:
    try:
        parsed = sqlglot.parse(sql, read=reader, error_level=ErrorLevel.RAISE)
    except ParseError as error:
        raise _parse_error(sql, error, dialect) from None
    except TokenError:
        raise WardedError(ErrorCode.PARSE_ERROR, "The SQL could not be tokenized.") from None
    except RecursionError:
        raise WardedError(
            ErrorCode.PARSE_ERROR,
            "The SQL is nested too deeply to parse.",
            hint="Flatten the query, for example with CTEs.",
        ) from None
    statements = [s for s in parsed if s is not None and not isinstance(s, exp.Semicolon)]
    if not statements:
        raise WardedError(ErrorCode.PARSE_ERROR, "The SQL holds no statement.")
    if len(statements) > 1:
        raise WardedError(
            ErrorCode.MULTI_STATEMENT,
            f"The input holds {len(statements)} statements.",
            details={"statements": len(statements)},
        )
    return statements[0]


def _parse_error(sql: str, error: ParseError, dialect: str) -> WardedError:
    info = error.errors[0] if error.errors else {}
    line = info.get("line")
    col = info.get("col")
    description = str(info.get("description") or "unexpected token").split(". Line")[0]
    position: Position | None = None
    if isinstance(line, int) and isinstance(col, int) and line >= 1:
        # SQLGlot reports the column just past the offending token: map it back to the
        # token so the position marks its start.
        offset = _offset_of(sql, line, max(col, 1))
        highlight = str(info.get("highlight") or "")
        start = max(0, offset - len(highlight)) if highlight else max(0, offset - 1)
        if highlight and sql[start : start + len(highlight)] != highlight:
            start = max(0, offset - 1)
        position = position_at(sql, start, start + max(len(highlight), 1))
    return WardedError(
        ErrorCode.PARSE_ERROR,
        f"The SQL could not be parsed as {dialect}: {description}.",
        position=position,
    )


def _offset_of(sql: str, line: int, col: int) -> int:
    offset = 0
    for _ in range(line - 1):
        nxt = sql.find("\n", offset)
        if nxt < 0:
            break
        offset = nxt + 1
    return min(len(sql), offset + col - 1)


# =========================================================================== step 4: tree


def _check_root(ast: exp.Expr) -> exp.Expr:
    if isinstance(ast, exp.Values):
        return _wrap_values(ast)
    # Unwrap redundant parentheses around the whole query: ((SELECT 1)).
    while (
        isinstance(ast, exp.Subquery)
        and isinstance(ast.this, exp.Query)
        and not any(ast.args.get(k) for k in ast.args if k != "this")
    ):
        inner = ast.this
        inner.pop()
        ast = inner
    if not isinstance(ast, _ROOTS):
        raise WardedError(
            ErrorCode.WRITE_DENIED,
            f"Only queries are allowed; this is a {type(ast).__name__} statement.",
            details={"statement": type(ast).__name__.upper()},
        )
    return ast


def _wrap_values(values: exp.Values) -> exp.Select:
    """``VALUES (...)`` as a root becomes ``SELECT * FROM (VALUES ...) AS v(column1, ...)``
    so it is a query with portable column names."""
    width = 0
    first = values.expressions[0] if values.expressions else None
    if isinstance(first, exp.Tuple):
        width = len(first.expressions)
    elif first is not None:
        width = 1
    alias = exp.TableAlias(
        this=exp.to_identifier("v"),
        columns=[exp.to_identifier(f"column{i + 1}") for i in range(width)],
    )
    values.set("alias", alias)
    return exp.select("*").from_(values)


def _check_shape(ast: exp.Expr) -> None:
    """Caps on the structures later stages analyse recursively (LIMIT_EXCEEDED), and
    constructs no stage supports (UNSUPPORTED_SQL). Iterative, so it runs before anything
    that recurses over the tree."""
    ctes = set_operations = blocks = 0
    for node in ast.walk():
        if isinstance(node, exp.CTE):
            ctes += 1
        elif isinstance(node, exp.SetOperation):
            set_operations += 1
        elif isinstance(node, (exp.Select, exp.Values)):
            blocks += 1
        elif isinstance(node, exp.Columns):
            # DuckDB's COLUMNS(...) star expression: binding cannot see which columns it
            # selects, so it is refused rather than run with guessed names and masks.
            raise WardedError(
                ErrorCode.UNSUPPORTED_SQL,
                "COLUMNS(...) is not supported.",
                hint="List the columns you want, or use * with EXCLUDE.",
                details={"construct": "COLUMNS"},
            )
        elif isinstance(node, exp.Pivot) and node.arg_key != "pivots":
            # DuckDB's PIVOT or UNPIVOT *statement* used as a query inside another (a
            # statement on its own is WRITE_DENIED at step 2). SQLGlot's scope analysis
            # cannot traverse it, so binding failed in its internals (security review 4).
            kind = "UNPIVOT" if node.args.get("unpivot") else "PIVOT"
            raise WardedError(
                ErrorCode.UNSUPPORTED_SQL,
                f"A {kind} statement inside another query is not supported.",
                hint="Use conditional aggregation, e.g. count(*) FILTER (WHERE region = 'EMEA').",
                details={"construct": kind},
            )
    for count, cap, what in (
        (ctes, MAX_CTES, "common table expressions"),
        (set_operations, MAX_SET_OPERATIONS, "set operations"),
        (blocks, MAX_QUERY_BLOCKS, "query blocks"),
    ):
        if count > cap:
            raise WardedError(
                ErrorCode.LIMIT_EXCEEDED,
                f"The query has {count} {what}; the limit is {cap}.",
                hint="Split the work into several queries, or simplify it.",
                details={"limit": what.replace(" ", "_"), "count": count, "max": cap},
            )


def _check_tree(ast: exp.Expr, sql: str) -> None:
    for node in ast.walk():
        if isinstance(node, _WRITE_NODES):
            kind = type(node).__name__.upper()
            raise WardedError(
                ErrorCode.WRITE_DENIED,
                f"The query contains a {kind} clause or statement; only reads are allowed.",
                position=_node_position(node, sql),
                details={"statement": kind},
            )
        if isinstance(node, exp.Select):
            if node.args.get("into") is not None:
                raise WardedError(
                    ErrorCode.WRITE_DENIED,
                    "SELECT ... INTO creates a table; only reads are allowed.",
                    details={"statement": "SELECT INTO"},
                )
            if node.args.get("locks"):
                raise WardedError(
                    ErrorCode.WRITE_DENIED,
                    "Locking reads (FOR UPDATE / FOR SHARE) are not allowed.",
                    details={"statement": "LOCK"},
                )


def _node_position(node: exp.Expr, sql: str) -> Position | None:
    for candidate in node.walk():
        if isinstance(candidate, exp.Identifier):
            start = candidate.meta.get("start") if candidate.meta else None
            end = candidate.meta.get("end") if candidate.meta else None
            if isinstance(start, int):
                return position_at(sql, start, (end + 1) if isinstance(end, int) else None)
    return None


# =========================================================================== step 5


def _check_reserved(ast: exp.Expr, sql: str) -> None:
    # Every ``__warded`` name is reserved: scan references (``__warded_s1``), reserved CTE
    # names (``__wardedcte_1``) and mask helpers. A caller who could write one could
    # collide with the names the binder introduces.
    for node in ast.walk():
        if isinstance(node, exp.Identifier) and node.name.lower().startswith(RESERVED_PREFIX):
            raise WardedError(
                ErrorCode.PARSE_ERROR,
                f"Identifiers starting with '{RESERVED_PREFIX}' are reserved.",
                hint="Rename the table, column or alias.",
                position=_node_position(node, sql),
                details={"identifier": node.name},
            )


def _check_parameters(ast: exp.Expr) -> None:
    for node in ast.walk():
        if isinstance(node, _PARAMETER_NODES):
            raise WardedError(
                ErrorCode.UNSUPPORTED_SQL,
                "Bind parameters and session variables are not supported.",
                hint="Write literal values into the SQL.",
                details={"construct": node.sql()},
            )


def _in_from(node: exp.Expr) -> bool:
    parent = node.parent
    if node.arg_key != "this":
        return False
    return isinstance(parent, (exp.Table, exp.From, exp.Join, exp.Lateral))


def _check_functions(ast: exp.Expr, dialect: str, sql: str, tokens: Sequence[Token]) -> None:
    for node in ast.walk():
        if not isinstance(node, exp.Func):
            continue
        offending = check_function(node, dialect=dialect, in_from=_in_from(node))
        if offending is not None:
            token = _find_token(tokens, offending) if isinstance(node, exp.Anonymous) else None
            raise WardedError(
                ErrorCode.FUNCTION_DENIED,
                f"The function '{offending}' is not allowed"
                + (" as a table source." if _in_from(node) else "."),
                position=_token_position(sql, token) if token is not None else None,
                details={"function": offending},
            )
    oversized = oversized_value(ast, dialect=dialect)
    if oversized is not None:
        raise _size_error(oversized)


def _size_error(oversized: Oversized) -> WardedError:
    name = oversized.function
    details: dict[str, JsonValue] = {"function": name}
    if oversized.size is not None:
        message = (
            f"'{name}' may build a value of {oversized.size} characters; the limit is"
            f" {MAX_SIZED_ARGUMENT}."
        )
        details.update(size=oversized.size, limit=MAX_SIZED_ARGUMENT)
    elif oversized.data_units is not None:
        message = (
            f"'{name}' may build a value holding {oversized.data_units} copies of the values"
            f" it reads; the limit is {MAX_DATA_UNITS}."
        )
        details.update(data_units=oversized.data_units, limit=MAX_DATA_UNITS)
    else:
        message = f"'{name}' builds a value of unbounded size: {oversized.reason}."
        details.update(size=None, limit=MAX_SIZED_ARGUMENT)
    return WardedError(
        ErrorCode.LIMIT_EXCEEDED,
        message,
        hint=(
            "Build smaller values: sizes, widths and format strings must be small literals,"
            " and a recursive CTE must not grow a value in every step."
        ),
        details=details,
    )


def _int_literal(node: exp.Expr | None) -> int | None:
    """The value of a non-negative integer literal, else None."""
    if isinstance(node, exp.Literal) and not node.is_string and node.this.isdigit():
        return int(node.this)
    return None


def _check_limits(ast: exp.Expr, max_rows: int) -> None:
    for node in ast.walk():
        target: exp.Expr | None
        if isinstance(node, (exp.Limit, exp.Offset)):
            target = node.expression
        elif isinstance(node, exp.Fetch):
            target = node.args.get("count")
            if target is None:
                continue  # FETCH FIRST ROW ONLY: one row
        else:
            continue
        if _int_literal(target) is None:
            raise WardedError(
                ErrorCode.LIMIT_EXCEEDED,
                f"{type(node).__name__.upper()} must be a non-negative integer literal.",
                details={"max_rows": max_rows},
            )
    outer = ast.args.get("limit")
    if isinstance(outer, (exp.Limit, exp.Fetch)):
        value = _int_literal(
            outer.expression if isinstance(outer, exp.Limit) else outer.args.get("count")
        )
        if value is not None and value > max_rows:
            raise WardedError(
                ErrorCode.LIMIT_EXCEEDED,
                f"LIMIT {value} is above the row cap of {max_rows}.",
                details={"max_rows": max_rows, "limit": value},
            )


def _check_round_trip(ast: exp.Expr, reader: Dialect) -> None:
    try:
        first = ast.sql(dialect=reader, comments=False, unsupported_level=ErrorLevel.RAISE)
        again = [s for s in sqlglot.parse(first, read=reader) if s is not None]
        second = (
            again[0].sql(dialect=reader, comments=False, unsupported_level=ErrorLevel.RAISE)
            if len(again) == 1
            else None
        )
    except (ParseError, TokenError, UnsupportedError) as error:
        raise WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            "The query uses a construct that cannot be regenerated safely.",
            details={"construct": str(error).splitlines()[0][:200]},
        ) from None
    if second != first:
        raise WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            "The query does not survive a regeneration round trip unchanged.",
            hint="Simplify the query; explain_query shows how it is read.",
            details={"construct": "round_trip"},
        )
