"""Mask specs to canonical expressions. Owner: WP-4.

================  ==========================================================
``null``          ``CAST(NULL AS <type>)``
``redact``        ``'<replacement>'`` (default ``'***'``); no prefix, suffix or domain
``hash``          ``warded.sql.dialects.hash_text(col)``: pseudonymous, joinable, and
                  guessable for low-entropy values (documented; use redact for secrecy)
``partial``       ``'<replacement>' || RIGHT(CAST(col AS TEXT), keep_last)``
``band``          ``FLOOR(col / width) * width``
``expression``    operator SQL with ``{column}`` replaced by the column node
================  ==========================================================

The masked expression keeps the column's name as its alias, so star expansion and
explicit references both read the masked value.
"""

from __future__ import annotations

from sqlglot import exp

from warded.config.models import MaskSpec
from warded.types import DataType

__all__ = ["mask_expression"]


def mask_expression(column: exp.Expr, spec: MaskSpec, *, data_type: DataType) -> exp.Expr:
    raise NotImplementedError("WP-4: mask_expression")
