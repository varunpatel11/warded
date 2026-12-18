"""Mask specs to canonical expressions. Owner: WP-4.

================  ==========================================================
``null``          ``CAST(NULL AS <type>)``
``redact``        ``'<replacement>'`` (default ``'***'``); no prefix, suffix or domain
``hash``          ``warded.sql.dialects.hash_text(col)``: pseudonymous, joinable, and
                  guessable for low-entropy values (documented; use redact for secrecy)
``partial``       ``'<replacement>' || <last keep_last characters of CAST(col AS TEXT)>``
                  only when the value is longer than ``keep_last``; shorter values become
                  ``'<replacement>'`` so a short value is never shown whole
``band``          ``FLOOR(CAST(col AS DOUBLE) / width) * width``
``expression``    operator SQL with ``{column}`` replaced by the column node
================  ==========================================================

The masked expression keeps the column's name as its alias, so star expansion and
explicit references both read the masked value.
"""

from __future__ import annotations

from typing import Final

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from warded.config.models import MaskSpec
from warded.errors import ErrorCode, WardedError
from warded.policy.patterns import sql_type
from warded.sql import dialects as _dialects
from warded.types import CANONICAL_DIALECT, DataType, MaskKind

__all__ = ["mask_expression", "masked_type", "parse_mask_sql"]

_COLUMN_TOKEN: Final = "__warded_mask_column"  # noqa: S105 - a placeholder column name


def parse_mask_sql(sql: str) -> exp.Expr:
    """Parse an ``expression`` mask (canonical dialect) with ``{column}`` as a placeholder
    column. Raises CONFIG_INVALID when it does not parse to a scalar expression."""
    try:
        tree = sqlglot.parse_one(sql.replace("{column}", _COLUMN_TOKEN), read=CANONICAL_DIALECT)
    except ParseError as exc:
        raise WardedError(
            ErrorCode.CONFIG_INVALID, f"mask expression does not parse: {exc}"
        ) from None
    if isinstance(tree, exp.Query) or not any(
        c.name == _COLUMN_TOKEN for c in tree.find_all(exp.Column)
    ):
        raise WardedError(
            ErrorCode.CONFIG_INVALID, "a mask expression must be a scalar expression of {column}"
        )
    return tree


def mask_expression(column: exp.Expr, spec: MaskSpec, *, data_type: DataType) -> exp.Expr:
    """The canonical masked value of ``column`` (an expression over the raw column)."""
    kind = spec.kind
    if kind is MaskKind.NULL:
        target = sql_type(data_type)
        return exp.cast(exp.null(), target) if target is not None else exp.null()
    if kind is MaskKind.REDACT:
        return exp.Literal.string(spec.replacement)
    if kind is MaskKind.HASH:
        return _dialects.hash_text(column.copy())
    if kind is MaskKind.PARTIAL:
        keep = spec.keep_last or 1
        text = exp.cast(column.copy(), exp.DataType.build("TEXT"))
        length = exp.Length(this=text.copy())
        tail = exp.Substring(
            this=text.copy(),
            start=exp.Add(
                this=exp.Sub(this=length.copy(), expression=exp.Literal.number(keep)),
                expression=exp.Literal.number(1),
            ),
        )
        return exp.Case(
            ifs=[
                exp.If(
                    this=exp.GT(this=length, expression=exp.Literal.number(keep)),
                    true=exp.DPipe(this=exp.Literal.string(spec.replacement), expression=tail),
                )
            ],
            default=exp.Literal.string(spec.replacement),
        )
    if kind is MaskKind.BAND:
        width = exp.Literal.number(spec.width if spec.width is not None else 1)
        ratio = exp.Div(
            this=exp.cast(column.copy(), exp.DataType.build("DOUBLE")), expression=width
        )
        return exp.Mul(this=exp.Floor(this=ratio), expression=width.copy())
    if kind is MaskKind.EXPRESSION:
        tree = parse_mask_sql(spec.sql or "")
        for node in list(tree.find_all(exp.Column)):
            if node.name == _COLUMN_TOKEN and not node.table:
                node.replace(column.copy())
        return exp.Paren(this=tree)
    raise WardedError(ErrorCode.INTERNAL_ERROR, f"unknown mask kind {kind}")


def masked_type(spec: MaskSpec, data_type: DataType) -> DataType:
    """Logical type of the masked value."""
    if spec.kind in (MaskKind.REDACT, MaskKind.HASH, MaskKind.PARTIAL):
        return DataType.STRING
    if spec.kind is MaskKind.BAND:
        return DataType.FLOAT
    if spec.kind is MaskKind.EXPRESSION:
        return DataType.OPAQUE
    return data_type
