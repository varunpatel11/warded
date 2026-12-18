"""One dialect definition per backend, owned by rendering. Owner: WP-2.

Canonical expressions are built once (by the semantic compiler and the policy engine)
and adapted per backend here. Known traps to cover with golden tests: SQLite has no
``DATE_TRUNC`` (SQLGlot emits ``TIMESTAMP_TRUNC``) and no SHA-256 (SQLGlot emits
``SHA2``); Postgres ``sha256`` needs bytea; MySQL has no FULL OUTER JOIN; time-zone
qualifiers in casts; backslashes in string literals; weeks start on Monday everywhere.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from sqlglot import exp

from warded.types import TimeGrain

__all__ = ["DialectProfile", "hash_text", "profile", "truncate_time"]


@dataclass(frozen=True, slots=True)
class DialectProfile:
    name: str  # SQLGlot dialect
    supports_full_outer_join: bool
    supports_null_safe_eq: bool
    prepare: Callable[[exp.Expr], exp.Expr]  # canonical -> backend-ready (on a copy)


def profile(dialect: str) -> DialectProfile:
    """Profile for sqlite, duckdb, postgres, mysql, snowflake, bigquery or databricks.
    Raises CONFIG_INVALID for anything else."""
    raise NotImplementedError("WP-2: profile")


def truncate_time(expr: exp.Expr, grain: TimeGrain) -> exp.Expr:
    """Canonical period-start DATE for ``expr`` at ``grain`` (Monday weeks); profiles
    rewrite it for backends without DATE_TRUNC. Output renders as 'YYYY-MM-DD'."""
    raise NotImplementedError("WP-2: truncate_time")


def hash_text(expr: exp.Expr) -> exp.Expr:
    """Canonical lowercase hex SHA-256 of ``CAST(expr AS TEXT)``; SQLite renders it as
    the connector-registered UDF ``warded_sha256``."""
    raise NotImplementedError("WP-2: hash_text")
