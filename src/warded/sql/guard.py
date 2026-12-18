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
   ``Select`` with ``into``, or a locking clause -> WRITE_DENIED.
5. **Functions and limits.** Every function must pass ``warded.sql.functions``
   (FUNCTION_DENIED with ``details.function``); table functions are denied unless
   allow-listed. Every LIMIT/OFFSET must be a non-negative integer literal, and the
   outermost LIMIT must be <= ``max_rows`` (LIMIT_EXCEEDED with ``details.max_rows``).
   Identifiers starting with ``__warded`` are reserved (PARSE_ERROR).

The returned AST is the only representation later stages use.
"""

from __future__ import annotations

from sqlglot import exp

__all__ = ["guard_sql"]


def guard_sql(sql: str, *, dialect: str, max_rows: int) -> exp.Expr:
    """Validate ``sql`` as exactly one read-only query in ``dialect`` and return its AST.

    Raises PARSE_ERROR, UNSUPPORTED_SQL, MULTI_STATEMENT, WRITE_DENIED, FUNCTION_DENIED or
    LIMIT_EXCEEDED. The acceptance oracle is ``evals/governance/attacks.yaml``: every
    guard-level case must land in its expected family and every ``allowed_controls``
    case must pass.
    """
    raise NotImplementedError("WP-2: guard_sql")
