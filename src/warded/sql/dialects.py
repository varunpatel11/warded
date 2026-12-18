"""One dialect definition per backend, owned by rendering. Owner: WP-2.

Canonical expressions are built once (by the semantic compiler and the policy engine)
and adapted per backend here. Known traps to cover with golden tests: SQLite has no
``DATE_TRUNC`` (SQLGlot emits ``TIMESTAMP_TRUNC``) and no SHA-256 (SQLGlot emits
``SHA2``); Postgres ``sha256`` needs bytea; MySQL has no FULL OUTER JOIN; time-zone
qualifiers in casts; backslashes in string literals; weeks start on Monday everywhere.

Canonical forms (what other packages build):

- ``truncate_time(x, grain)`` -> ``CAST(DATE_TRUNC('<GRAIN>', CAST(x AS DATE)) AS DATE)``
  (an ``exp.DateTrunc`` inside casts). DuckDB, Postgres, Databricks and Snowflake
  truncate weeks to Monday natively (Snowflake with the default ``WEEK_START = 0``);
  BigQuery is rendered as ``WEEK(MONDAY)`` by SQLGlot; SQLite and MySQL are rewritten
  into date arithmetic by ``prepare``.
- ``hash_text(x)`` -> ``SHA2(CAST(x AS TEXT), 256)``: lowercase hex SHA-256. SQLite calls
  the connector-registered UDF ``warded_sha256``; Postgres goes through bytea
  (``encode(sha256(convert_to(x, 'UTF8')), 'hex')``); BigQuery wraps ``TO_HEX``.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final

from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.types import TimeGrain

__all__ = [
    "SQLITE_FUNCTIONS",
    "SQLITE_HASH_UDF",
    "DialectProfile",
    "hash_text",
    "profile",
    "truncate_time",
]

SQLITE_HASH_UDF: Final = "warded_sha256"
"""Name of the SHA-256 UDF the SQLite connector registers (WP-1)."""

_GRAIN_UNITS: Final = {
    TimeGrain.DAY: "DAY",
    TimeGrain.WEEK: "WEEK",
    TimeGrain.MONTH: "MONTH",
    TimeGrain.QUARTER: "QUARTER",
    TimeGrain.YEAR: "YEAR",
}


@dataclass(frozen=True, slots=True)
class DialectProfile:
    name: str  # SQLGlot dialect
    supports_full_outer_join: bool
    supports_null_safe_eq: bool
    prepare: Callable[[exp.Expr], exp.Expr]  # canonical -> backend-ready (on a copy)
    # Read scans that mask, deny or hide columns without secondary indexes (SQLite
    # ``NOT INDEXED``). Every SQLite index carries the rowid, so a covering index on a
    # protected column would otherwise order the rows of an unordered query, or the ties
    # of an ORDER BY on the masked value, by the raw values.
    unindexed_restricted_scans: bool = False
    # Lower-cased names of the functions the backend implements, when tracked. SQL
    # written in the canonical dialect (unpinned SQL, semantic queries) is pushed down
    # whole only if every function renders to one of these; otherwise it runs in the
    # federation engine. None: SQLGlot's transpilation is trusted.
    functions: frozenset[str] | None = None


# =========================================================================== canonical


def truncate_time(expr: exp.Expr, grain: TimeGrain) -> exp.Expr:
    """Canonical period-start DATE for ``expr`` at ``grain`` (Monday weeks); profiles
    rewrite it for backends without DATE_TRUNC. Output renders as 'YYYY-MM-DD'."""
    unit = _GRAIN_UNITS[TimeGrain(grain)]
    day = exp.cast(expr.copy(), exp.DataType.Type.DATE)
    trunc = exp.DateTrunc(this=day, unit=exp.var(unit))  # type: ignore[no-untyped-call]
    return exp.cast(trunc, exp.DataType.Type.DATE)


def hash_text(expr: exp.Expr) -> exp.Expr:
    """Canonical lowercase hex SHA-256 of ``CAST(expr AS TEXT)``; SQLite renders it as
    the connector-registered UDF ``warded_sha256``."""
    return exp.SHA2(
        this=exp.cast(expr.copy(), exp.DataType.Type.TEXT), length=exp.Literal.number(256)
    )


# =========================================================================== helpers


def _fn(name: str, *args: exp.Expr) -> exp.Anonymous:
    """A function call rendered verbatim (no transpilation surprises)."""
    return exp.Anonymous(this=name, expressions=list(args))


def _lit(value: str) -> exp.Literal:
    return exp.Literal.string(value)


def _num(value: int) -> exp.Expr:
    return exp.Literal.number(value)


def _unit_of(node: exp.Expr) -> str:
    unit = node.args.get("unit")
    if isinstance(unit, exp.Expr):
        return unit.name.upper()
    return str(unit or "").upper()


def _is_sha256(node: exp.Expr) -> bool:
    if not isinstance(node, exp.SHA2):
        return False
    length = node.args.get("length")
    return length is None or (isinstance(length, exp.Literal) and length.this == "256")


def _unsupported(construct: str, dialect: str) -> WardedError:
    return WardedError(
        ErrorCode.UNSUPPORTED_SQL,
        f"{construct} cannot be rendered for {dialect}.",
        details={"construct": construct, "dialect": dialect},
    )


# =========================================================================== SQLite


def _sqlite_trunc(x: exp.Expr, unit: str) -> exp.Expr:
    def strftime_int(fmt: str) -> exp.Expr:
        return exp.cast(_fn("strftime", _lit(fmt), x.copy()), exp.DataType.Type.INT)

    if unit == "DAY":
        return _fn("date", x.copy())
    if unit == "WEEK":
        # back to Monday: %w is 0 for Sunday, so (%w + 6) % 7 days since Monday
        days = exp.Paren(
            this=exp.Mod(
                this=exp.Paren(this=exp.Add(this=strftime_int("%w"), expression=_num(6))),
                expression=_num(7),
            )
        )
        shift = exp.DPipe(this=exp.DPipe(this=_lit("-"), expression=days), expression=_lit(" days"))
        return _fn("date", x.copy(), shift)
    if unit == "MONTH":
        return _fn("date", x.copy(), _lit("start of month"))
    if unit == "QUARTER":
        months = exp.Paren(
            this=exp.Mod(
                this=exp.Paren(this=exp.Sub(this=strftime_int("%m"), expression=_num(1))),
                expression=_num(3),
            )
        )
        shift = exp.DPipe(
            this=exp.DPipe(this=_lit("-"), expression=months), expression=_lit(" months")
        )
        return _fn("date", x.copy(), _lit("start of month"), shift)
    if unit == "YEAR":
        return _fn("date", x.copy(), _lit("start of year"))
    raise _unsupported(f"DATE_TRUNC({unit})", "sqlite")


def _prepare_sqlite(ast: exp.Expr) -> exp.Expr:
    def rewrite(node: exp.Expr) -> exp.Expr:
        if isinstance(node, (exp.DateTrunc, exp.TimestampTrunc)):
            return _sqlite_trunc(node.this, _unit_of(node))
        if _is_sha256(node):
            return _fn(SQLITE_HASH_UDF, node.this.copy())
        return node

    return ast.copy().transform(rewrite, copy=False)


# =========================================================================== MySQL


def _mysql_trunc(x: exp.Expr, unit: str) -> exp.Expr:
    def interval(amount: exp.Expr, what: str) -> exp.Interval:
        return exp.Interval(this=amount, unit=exp.var(what))

    day = _fn("DATE", x.copy())
    if unit == "DAY":
        return day
    if unit == "WEEK":
        return _fn("DATE_SUB", day, interval(_fn("WEEKDAY", x.copy()), "DAY"))
    if unit == "MONTH":
        back = exp.Paren(this=exp.Sub(this=_fn("DAYOFMONTH", x.copy()), expression=_num(1)))
        return _fn("DATE_SUB", day, interval(back, "DAY"))
    year_start = _fn("MAKEDATE", _fn("YEAR", x.copy()), _num(1))
    if unit == "YEAR":
        return year_start
    if unit == "QUARTER":
        back = exp.Paren(this=exp.Sub(this=_fn("QUARTER", x.copy()), expression=_num(1)))
        return _fn("DATE_ADD", year_start, interval(back, "QUARTER"))
    raise _unsupported(f"DATE_TRUNC({unit})", "mysql")


def _prepare_mysql(ast: exp.Expr) -> exp.Expr:
    def rewrite(node: exp.Expr) -> exp.Expr:
        if isinstance(node, (exp.DateTrunc, exp.TimestampTrunc)):
            return _mysql_trunc(node.this, _unit_of(node))
        if isinstance(node, exp.Join) and str(node.args.get("side") or "").upper() == "FULL":
            raise _unsupported("FULL OUTER JOIN", "mysql")
        return node

    return ast.copy().transform(rewrite, copy=False)


# =========================================================================== others


def _prepare_postgres(ast: exp.Expr) -> exp.Expr:
    def rewrite(node: exp.Expr) -> exp.Expr:
        if _is_sha256(node):
            raw = _fn("SHA256", _fn("CONVERT_TO", node.this.copy(), _lit("UTF8")))
            return _fn("ENCODE", raw, _lit("hex"))
        return node

    return ast.copy().transform(rewrite, copy=False)


def _prepare_bigquery(ast: exp.Expr) -> exp.Expr:
    def rewrite(node: exp.Expr) -> exp.Expr:
        if _is_sha256(node):
            return _fn("TO_HEX", _fn("SHA256", node.this.copy()))
        return node

    return ast.copy().transform(rewrite, copy=False)


def _prepare_plain(ast: exp.Expr) -> exp.Expr:
    return ast.copy()


SQLITE_FUNCTIONS: Final = frozenset(
    {
        # core scalar functions
        "abs", "char", "coalesce", "concat", "concat_ws", "format", "hex", "ifnull", "iif",
        "instr", "length", "like", "likelihood", "likely", "lower", "ltrim", "max", "min",
        "nullif", "octet_length", "printf", "quote", "random", "replace", "round", "rtrim",
        "sign", "soundex", "substr", "substring", "trim", "typeof", "unhex", "unicode",
        "unlikely", "upper", "cast",
        # aggregates and windows
        "avg", "count", "group_concat", "string_agg", "sum", "total", "row_number", "rank",
        "dense_rank", "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value",
        "last_value", "nth_value",
        # dates and times
        "date", "time", "datetime", "julianday", "unixepoch", "strftime", "timediff",
        # math (SQLITE_ENABLE_MATH_FUNCTIONS, on in the builds Python ships)
        "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "ceil", "ceiling", "cos",
        "cosh", "degrees", "exp", "floor", "ln", "log", "log10", "log2", "mod", "pi", "pow",
        "power", "radians", "sin", "sinh", "sqrt", "tan", "tanh", "trunc",
        # json
        "json", "json_array", "json_array_length", "json_extract", "json_insert",
        "json_object", "json_patch", "json_remove", "json_replace", "json_set", "json_type",
        "json_valid", "json_quote", "json_group_array", "json_group_object",
        # the connector's hash UDF (hash masks)
        SQLITE_HASH_UDF,
    }
)  # fmt: skip
"""SQLite's built-in functions (3.44+ as linked by Python), lower case."""

_PROFILES: Final[dict[str, DialectProfile]] = {
    "sqlite": DialectProfile(
        name="sqlite",
        # FULL OUTER JOIN arrived in SQLite 3.39; this is the library Python links.
        supports_full_outer_join=sqlite3.sqlite_version_info >= (3, 39, 0),
        supports_null_safe_eq=True,  # rendered as IS
        prepare=_prepare_sqlite,
        unindexed_restricted_scans=True,
        functions=SQLITE_FUNCTIONS,
    ),
    "duckdb": DialectProfile("duckdb", True, True, _prepare_plain),
    "postgres": DialectProfile("postgres", True, True, _prepare_postgres),
    "mysql": DialectProfile("mysql", False, True, _prepare_mysql),  # <=> for null-safe
    "snowflake": DialectProfile("snowflake", True, True, _prepare_plain),
    "bigquery": DialectProfile("bigquery", True, True, _prepare_bigquery),
    "databricks": DialectProfile("databricks", True, True, _prepare_plain),
}


def profile(dialect: str) -> DialectProfile:
    """Profile for sqlite, duckdb, postgres, mysql, snowflake, bigquery or databricks.
    Raises CONFIG_INVALID for anything else."""
    found = _PROFILES.get(dialect)
    if found is None:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"Unsupported SQL dialect {dialect!r}.",
            details={"dialect": dialect, "supported": ", ".join(sorted(_PROFILES))},
        )
    return found
