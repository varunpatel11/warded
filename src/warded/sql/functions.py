"""Function allow-lists per dialect. Owner: WP-2.

Policy (deny by default):

- Typed SQLGlot function nodes are allowed unless their class is in ``DENIED_TYPED``
  (file, network, extension, system and catalog readers, sleeps, sequence writers).
- ``exp.Anonymous`` functions (names SQLGlot does not model) are allowed only when the
  lower-cased name is in ``ANONYMOUS_ALLOWED[dialect]``.
- Table-valued functions (a function in FROM/JOIN position) are denied unless in
  ``TABLE_FUNCTIONS_ALLOWED[dialect]`` (empty by default: ``range``,
  ``generate_series``, ``pragma_*``, ``duckdb_*``, ``read_*``, ``sqlite_scan`` are denied).
- Mask helpers (``warded_*``) are never callable from caller SQL.

Tune with the attack corpus: ``fn-*``/``ns-*``/``res-*`` must be denied and every
``ok-*``/``mask-*`` control must pass.

Two extra belts on top of the class and allow-lists:

- ``DENIED_NAME_PREFIXES`` / ``DENIED_NAMES`` are checked against every function's
  names (typed or not), so a dangerous function SQLGlot starts modelling in a later
  release stays denied even before the typed deny-list learns its class.
- ``oversized_value`` bounds the size of every value a query builds. Value builders
  (``repeat``, ``lpad``/``rpad``, ``space``, ``format``/``printf`` widths, ``replace``,
  concatenation, string aggregation) multiply or add the bounds of their inputs, so
  nesting cannot escape the cap; their size arguments and format strings must be
  literals. The guard refuses a bound above ``MAX_SIZED_ARGUMENT`` (LIMIT_EXCEEDED).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import Final

from sqlglot import exp

__all__ = [
    "ANONYMOUS_ALLOWED",
    "DENIED_NAMES",
    "DENIED_NAME_PREFIXES",
    "MAX_SIZED_ARGUMENT",
    "SIZED_FUNCTIONS",
    "TABLE_FUNCTIONS_ALLOWED",
    "Oversized",
    "check_function",
    "denied_typed",
    "function_names",
    "oversized_value",
    "sized_argument",
]

# --------------------------------------------------------------------------- allow-lists

_COMMON: Final = frozenset(
    {
        # math
        "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil",
        "ceiling", "cos", "cosh", "cot", "degrees", "exp", "floor", "ln", "log", "log10",
        "log2", "mod", "pi", "pow", "power", "radians", "sin", "sinh", "sqrt", "tan",
        "tanh", "trunc", "greatest", "least", "isnan", "isinf", "isfinite", "gcd", "lcm",
        "factorial", "even", "bit_count",
        # strings
        "concat", "concat_ws", "char_length", "character_length", "octet_length",
        "ltrim", "rtrim", "btrim", "left", "right", "reverse", "position", "strpos",
        "starts_with", "ends_with", "contains", "split_part", "translate", "initcap",
        "ascii", "chr", "format", "printf", "lcase", "ucase", "soundex", "levenshtein",
        "jaro_similarity", "jaro_winkler_similarity", "hamming", "editdist3",
        # null handling and conditionals
        "ifnull", "nullif", "nvl", "nvl2", "iif", "coalesce",
        # aggregates and windows SQLGlot may leave untyped
        "median", "mode", "string_agg", "listagg", "any_value", "bool_and", "bool_or",
        "every", "count_if", "arg_max", "arg_min", "max_by", "min_by", "product",
        "stddev", "stddev_pop", "stddev_samp", "var_pop", "var_samp", "variance",
        "corr", "covar_pop", "covar_samp", "percentile_cont", "percentile_disc",
        "quantile", "quantile_cont", "quantile_disc", "approx_count_distinct",
        "approx_quantile", "kurtosis", "skewness", "entropy", "histogram",
        "row_number", "rank", "dense_rank", "percent_rank", "cume_dist", "ntile",
        "lag", "lead", "first_value", "last_value", "nth_value",
        # dates and times (pure)
        "date_part", "datepart", "date_diff", "datediff", "date_add", "date_sub",
        "dateadd", "datesub", "extract", "year", "month", "day", "hour", "minute",
        "second", "quarter", "week", "weekofyear", "dayofweek", "dayofmonth",
        "dayofyear", "isodow", "isoyear", "weekday", "yearweek", "last_day",
        "monthname", "dayname", "make_date", "make_time", "make_timestamp", "age",
        "to_date", "to_timestamp", "to_char", "to_number", "epoch", "epoch_ms",
        "date_format", "time_bucket", "now", "today", "current_date",
        # json (pure functions on values; json_each/json_tree are table functions)
        "json", "json_array", "json_array_length", "json_extract", "json_extract_path",
        "json_extract_path_text", "json_extract_string", "json_object", "json_quote",
        "json_type", "json_valid", "json_keys", "json_value", "json_group_array",
        "json_group_object", "json_patch", "json_remove", "json_replace", "json_set",
        "json_insert", "to_json", "array_to_json", "json_build_object",
        "json_build_array",
        # regex
        "regexp_matches", "regexp_replace", "regexp_extract", "regexp_full_match",
        "regexp_split_to_array", "regexp_like", "regexp_substr", "regexp_count",
        "regexp_instr",
    }
)  # fmt: skip

_SQLITE: Final = frozenset(
    {
        "unicode", "instr", "date", "datetime", "julianday", "time", "unixepoch",
        "timediff", "strftime", "total", "quote", "likely", "unlikely", "likelihood",
        "char", "typeof", "hex", "unhex", "substr", "like", "sign", "subtype",
    }
)  # fmt: skip

_DUCKDB: Final = frozenset(
    {
        "strftime", "strptime", "list_value", "list_extract", "list_contains",
        "list_has", "list_distinct", "list_sort", "list_reverse_sort", "list_slice",
        "list_aggregate", "list_transform", "list_filter", "list_concat",
        "list_position", "list_unique", "array_length", "array_contains", "array_slice",
        "array_position", "len", "string_split", "str_split", "string_to_array",
        "prefix", "suffix", "hash", "struct_pack", "struct_extract", "struct_insert",
        "row", "map", "map_keys", "map_values", "map_extract", "element_at",
        "cardinality", "flatten", "date_trunc", "datetrunc", "epoch_us", "epoch_ns",
        "make_timestamptz", "timezone", "to_days", "to_hours", "to_minutes",
        "to_seconds", "to_months", "to_years", "to_weeks", "nextafter", "list",
        "array_agg", "first", "last", "fsum", "sumkahan", "favg", "bit_and", "bit_or",
        "bit_xor", "group_concat", "array_to_string", "array_value", "base64",
        "from_base64", "to_base64", "url_encode", "url_decode", "uuid",
        "gen_random_uuid", "century", "decade", "millennium", "microsecond",
        "millisecond", "era", "julian", "current_localtime", "current_localtimestamp",
    }
)  # fmt: skip

_POSTGRES: Final = frozenset(
    {
        "date_trunc", "justify_days", "justify_hours", "justify_interval",
        "make_interval", "clock_timestamp", "statement_timestamp",
        "transaction_timestamp", "string_to_array", "array_to_string", "array_length",
        "array_position", "array_positions", "cardinality", "md5", "encode",
        "convert_to", "convert_from", "num_nonnulls", "num_nulls", "width_bucket",
        "scale", "div", "gen_random_uuid",
    }
)  # fmt: skip

_MYSQL: Final = frozenset(
    {
        "str_to_date", "makedate", "maketime", "period_add", "period_diff",
        "timestampdiff", "timestampadd", "from_days", "to_days", "unix_timestamp",
        "from_unixtime", "field", "elt", "find_in_set", "locate", "mid", "conv", "bin",
        "oct", "if",
    }
)  # fmt: skip

ANONYMOUS_ALLOWED: Final[Mapping[str, frozenset[str]]] = {
    "sqlite": _COMMON | _SQLITE,
    "duckdb": _COMMON | _DUCKDB,
    "postgres": _COMMON | _POSTGRES,
    "mysql": _COMMON | _MYSQL,
    "snowflake": _COMMON,
    "bigquery": _COMMON,
    "databricks": _COMMON,
}
"""Lower-cased names of untyped functions callers may use, per dialect."""

TABLE_FUNCTIONS_ALLOWED: Final[Mapping[str, frozenset[str]]] = {}
"""Table functions callers may use, per dialect. Empty: none."""

# --------------------------------------------------------------------------- deny-lists

_DENIED_TYPED_NAMES: Final = (
    # file, object store and network readers
    "ReadCSV",
    "ReadParquet",
    "ReadJSON",
    "ToFile",
    "Secret",
    # row generators (resource abuse) and table builders
    "GenerateSeries",
    "ExplodingGenerateSeries",
    "GenerateTable",
    "GenerateDateArray",
    "GenerateTimestampArray",
    "Seq1",
    "Seq2",
    "Seq4",
    "Seq8",
    "SplitToTable",
    "StrtokSplitToTable",
    "XMLTable",
    "JSONTable",
    # sequence writers
    "NextValueFor",
    # backend identity, session and system information
    "CurrentAccount",
    "CurrentAccountName",
    "CurrentAvailableRoles",
    "CurrentCatalog",
    "CurrentClient",
    "CurrentDatabase",
    "CurrentIpAddress",
    "CurrentOrganizationName",
    "CurrentOrganizationUser",
    "CurrentPath",
    "CurrentRegion",
    "CurrentRole",
    "CurrentRoleType",
    "CurrentSchema",
    "CurrentSchemas",
    "CurrentSecondaryRoles",
    "CurrentSession",
    "CurrentStatement",
    "CurrentTransaction",
    "CurrentUser",
    "CurrentUserId",
    "CurrentVersion",
    "CurrentWarehouse",
    "SessionUser",
    "Sleep",
)

DENIED_NAME_PREFIXES: Final = (
    "read_",
    "write_",
    "pg_",
    "duckdb_",
    "sqlite_",
    "pragma_",
    "http_",
    "lo_",
    "dblink",
    "warded",
    "__warded",
    "fts3",
    "fts4",
    "fts5",
)
"""Function names starting with these are denied whatever SQLGlot makes of them."""

DENIED_NAMES: Final = frozenset(
    {
        "glob", "query", "query_table", "getenv", "current_setting", "set_config",
        "setseed", "load_extension", "readfile", "writefile", "edit", "fsdir",
        "sleep", "nextval", "currval", "lastval", "setval", "version",
        "randomblob", "zeroblob", "changes", "total_changes", "last_insert_rowid",
        "parquet_scan", "parquet_metadata", "parquet_schema", "iceberg_scan",
        "delta_scan", "postgres_scan", "mysql_scan", "json_each", "json_tree",
        "system", "shell", "exec", "execute", "copy", "attach", "detach", "install",
        "load", "checkpoint", "summarize", "which_secret",
    }
)  # fmt: skip
"""Function names denied in every position and dialect (exact, lower case).

``glob`` is listed because DuckDB's ``glob()`` lists files; SQLite's ``GLOB`` operator
parses as a predicate, not a function, so it is unaffected."""

SIZED_FUNCTIONS: Final[Mapping[str, int]] = {
    # lower-cased function name -> index of the size argument
    "repeat": 1,
    "lpad": 1,
    "rpad": 1,
    "pad": 1,
    "space": 0,
}
MAX_SIZED_ARGUMENT: Final = 1_000_000
"""Largest value a query may build (characters or bytes), whatever the nesting."""

_AGG_ROW_FACTOR: Final = 1_000
"""Nominal number of rows a string aggregate (string_agg, group_concat) concatenates."""


@cache
def denied_typed() -> frozenset[type[exp.Expr]]:
    """SQLGlot function classes that are never allowed (e.g. ReadCSV and other readers)."""
    out: set[type[exp.Expr]] = set()
    for name in _DENIED_TYPED_NAMES:
        cls = getattr(exp, name, None)
        if isinstance(cls, type) and issubclass(cls, exp.Expr):
            out.add(cls)
    return frozenset(out)


def function_names(node: exp.Expr) -> tuple[str, ...]:
    """Every lower-cased name a function node is known by: the written name for untyped
    functions, else the class name and the SQL name (``ReadCSV`` -> ``readcsv``,
    ``read_csv``)."""
    if isinstance(node, exp.Anonymous):
        return (node.name.lower(),)
    names = [type(node).__name__.lower()]
    sql_name = getattr(node, "sql_name", None)
    if callable(sql_name):
        names.append(str(sql_name()).lower())
    return tuple(dict.fromkeys(names))


def _name_denied(names: tuple[str, ...]) -> bool:
    return any(n in DENIED_NAMES or n.startswith(DENIED_NAME_PREFIXES) for n in names)


def check_function(node: exp.Expr, *, dialect: str, in_from: bool) -> str | None:
    """Return the offending function name if ``node`` is not allowed, else None."""
    names = function_names(node)
    shown = names[-1]
    if _name_denied(names):
        return shown
    if in_from:
        allowed = TABLE_FUNCTIONS_ALLOWED.get(dialect, frozenset())
        return None if any(n in allowed for n in names) else shown
    if isinstance(node, exp.Anonymous):
        return None if names[0] in ANONYMOUS_ALLOWED.get(dialect, frozenset()) else shown
    if type(node) in denied_typed():
        return shown
    return None


def sized_argument(node: exp.Expr) -> exp.Expr | None:
    """The size argument of a value-building function (``repeat(s, n)`` -> ``n``)."""
    for name in function_names(node):
        index = SIZED_FUNCTIONS.get(name)
        if index is None:
            continue
        if isinstance(node, exp.Anonymous):
            args = list(node.expressions)
        else:
            args = [v for v in node.args.values() if isinstance(v, exp.Expr)]
        return args[index] if index < len(args) else None
    return None


# =========================================================================== value sizes

_PRINTF_SPEC: Final = re.compile(r"%[-+ #0']*(\*|\d+)?(?:\.(\*|\d*))?[hlLqjzt]*[a-zA-Z%]")
_FMT_FIELD: Final = re.compile(r"\{([^{}]*)\}")
_DIGITS: Final = re.compile(r"\d+")
_REPEAT_NAMES: Final = frozenset({"repeat"})
_PAD_NAMES: Final = frozenset({"pad", "lpad", "rpad"})
_SPACE_NAMES: Final = frozenset({"space"})
_FORMAT_NAMES: Final = frozenset({"format", "printf"})
_REPLACE_NAMES: Final = frozenset({"replace"})
_CONCAT_NAMES: Final = frozenset({"concat", "concat_ws", "dpipe", "concatws"})
_AGG_NAMES: Final = frozenset(
    {"groupconcat", "group_concat", "string_agg", "listagg", "arrayagg", "array_agg", "list"}
)


@dataclass(frozen=True, slots=True)
class Oversized:
    """A value the query may build beyond ``MAX_SIZED_ARGUMENT``, or with a size the
    guard cannot bound (a size argument or format string that is not a literal)."""

    node: exp.Expr
    function: str
    size: int | None  # None: unbounded (non-literal size)
    reason: str


class _UnboundedError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _args(node: exp.Expr) -> list[exp.Expr]:
    if isinstance(node, exp.Anonymous):
        return list(node.expressions)
    return [v for v in node.args.values() if isinstance(v, exp.Expr)]


def _arg(node: exp.Expr, key: str, index: int) -> exp.Expr | None:
    if isinstance(node, exp.Anonymous):
        args = list(node.expressions)
        return args[index] if index < len(args) else None
    found = node.args.get(key)
    return found if isinstance(found, exp.Expr) else None


def _size_literal(node: exp.Expr | None, what: str) -> int:
    if isinstance(node, exp.Literal) and not node.is_string and node.this.isdigit():
        return int(node.this)
    raise _UnboundedError(f"the {what} must be a non-negative integer literal")


def _format_bound(fmt: exp.Expr | None, args: list[exp.Expr], bound: dict[int, int]) -> int:
    if not (isinstance(fmt, exp.Literal) and fmt.is_string):
        raise _UnboundedError("the format string must be a literal")
    text = fmt.this
    widths = 0
    dynamic = False
    for match in _PRINTF_SPEC.finditer(text):
        for part in match.groups():
            if part == "*":
                dynamic = True
            elif part:
                widths += int(part)
    for match in _FMT_FIELD.finditer(text):
        spec = match.group(1).partition(":")[2]
        widths += sum(int(d) for d in _DIGITS.findall(spec))
    if "{" in "".join(m.group(1) for m in _FMT_FIELD.finditer(text)) or re.search(
        r"\{[^{}]*:[^{}]*\{", text
    ):
        dynamic = True  # a width taken from an argument: {:>{}}
    if dynamic:
        if not all(isinstance(a, exp.Literal) for a in args):
            raise _UnboundedError("a width taken from an argument must be a literal")
        widths += sum(int(a.this) for a in args if not a.is_string and a.this.isdigit())
    return len(text) + widths + sum(bound.get(id(a), 1) for a in args)


def _node_bound(node: exp.Expr, bound: dict[int, int]) -> int:
    names = set(function_names(node)) if isinstance(node, exp.Func) else set()
    if isinstance(node, exp.DPipe):
        names.add("dpipe")
    children = list(node.iter_expressions())

    def of(child: exp.Expr | None) -> int:
        return bound.get(id(child), 1) if child is not None else 1

    if isinstance(node, exp.Literal):
        return max(1, len(node.this))
    if names & _REPEAT_NAMES:
        return of(_arg(node, "this", 0)) * _size_literal(_arg(node, "times", 1), "repeat count")
    if names & _PAD_NAMES:
        return _size_literal(_arg(node, "expression", 1), "pad length")
    if names & _SPACE_NAMES:
        return _size_literal(_arg(node, "this", 0), "space count")
    if names & _FORMAT_NAMES:
        if isinstance(node, exp.Anonymous):
            args = list(node.expressions)
            return _format_bound(args[0] if args else None, args[1:], bound)
        return _format_bound(node.this, list(node.expressions), bound)
    if names & _REPLACE_NAMES:
        target = _arg(node, "replacement", 2)
        return of(_arg(node, "this", 0)) * max(1, of(target))
    if names & _CONCAT_NAMES:
        return max(1, sum(of(c) for c in children))
    if names & _AGG_NAMES:
        return max((of(c) for c in children), default=1) * _AGG_ROW_FACTOR
    return max((of(c) for c in children), default=1)


def _shown_name(node: exp.Expr) -> str:
    if isinstance(node, exp.DPipe):
        return "||"
    if isinstance(node, exp.Func):
        return function_names(node)[-1]
    return type(node).__name__.lower()


def oversized_value(ast: exp.Expr) -> Oversized | None:
    """The first value ``ast`` may build that is larger than ``MAX_SIZED_ARGUMENT``, or
    whose size cannot be bounded. Sizes are upper bounds in characters: literals count
    their length, other inputs (columns, parameters) count 1 (their size is the data's),
    value builders multiply or add the bounds of their inputs."""
    bound: dict[int, int] = {}
    for node in reversed(list(ast.walk(bfs=False))):  # children before parents
        name = _shown_name(node)
        try:
            size = _node_bound(node, bound)
        except _UnboundedError as why:
            return Oversized(node, name, None, why.reason)
        bound[id(node)] = size
        if size > MAX_SIZED_ARGUMENT:
            return Oversized(node, name, size, "too large")
    return None
