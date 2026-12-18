"""Function allow-lists per dialect. Owner: WP-2.

Policy: deny by default. A function is allowed only when it is on a reviewed list.

- A typed SQLGlot function node (SQLGlot models the function as its own class) is
  allowed only when its exact class is in ``TYPED_ALLOWED[dialect]``: boolean and
  conditional forms, casts, aggregates, window functions, math, string, date and JSON
  functions, plus DuckDB's list, struct and lambda functions. Every other class is
  FUNCTION_DENIED, including the classes a later SQLGlot release adds. Before security
  review 3 typed functions were allowed unless denied, and 170 of them passed, among
  them ``approx_quantiles(x, n)`` (rendered as a list of n + 1 literals, so the guard's
  own regeneration ran out of memory) and ``zipf(...)`` (rendered for DuckDB as a
  ``RANGE`` row generator).
- An ``exp.Anonymous`` function (a name SQLGlot does not model) is allowed only when its
  lower-cased name is in ``ANONYMOUS_ALLOWED[dialect]``.
- A table-valued function (a function in FROM/JOIN position) is denied unless it is in
  ``TABLE_FUNCTIONS_ALLOWED[dialect]``, which is empty: ``range``, ``generate_series``,
  ``unnest``, ``pragma_*``, ``duckdb_*``, ``read_*`` and ``sqlite_scan`` are denied.
- Mask helpers (``warded_*``) are never callable from caller SQL.

One extra belt on top of the allow-lists: ``DENIED_NAME_PREFIXES`` / ``DENIED_NAMES`` are
checked against every function's names (typed or not).

Every allowed function, typed or not, has a size rule in ``warded.sql.sizes``, which
bounds the values a query builds; the bound of a function without a rule is refused
(tests check both). ``format`` and ``printf`` are allowed only for SQLite and DuckDB,
whose format strings the size rules parse exactly. SQL is checked again after it is
rendered for the backend (``warded.sql.render``): no table function or row generator may
appear there either, since rendering can expand an allowed function into one.

Tune with the attack corpus: ``fn-*``/``ns-*``/``res-*`` must be denied and every
``ok-*``/``mask-*`` control must pass.
"""

from __future__ import annotations

from collections.abc import Mapping
from functools import cache
from typing import Final

from sqlglot import exp

__all__ = [
    "ANONYMOUS_ALLOWED",
    "DENIED_NAMES",
    "DENIED_NAME_PREFIXES",
    "ROW_GENERATORS",
    "ROW_GENERATOR_NAMES",
    "TABLE_FUNCTIONS_ALLOWED",
    "TYPED_ALLOWED",
    "check_function",
    "denied_typed",
    "function_names",
    "row_generator",
    "typed_allowed",
]

# --------------------------------------------------------------------------- typed

_TYPED_CORE: Final = (
    # boolean connectors, predicates and conditionals SQLGlot models as functions
    "And", "Or", "Xor", "Exists", "Case", "If", "Coalesce", "Nullif", "Greatest", "Least",
    "Collate",
    # casts
    "Cast", "TryCast",
    # aggregates
    "Count", "Sum", "Avg", "Min", "Max", "Median", "Mode", "Stddev", "StddevPop",
    "StddevSamp", "Variance", "VariancePop", "Corr", "CovarPop", "CovarSamp",
    "ApproxDistinct", "ApproxQuantile", "PercentileCont", "PercentileDisc", "Quantile",
    "AnyValue", "ArgMax", "ArgMin", "CountIf", "LogicalAnd", "LogicalOr", "Kurtosis",
    "Skewness", "BitwiseAndAgg", "BitwiseOrAgg", "BitwiseXorAgg", "Grouping", "GroupConcat",
    "RegrSlope", "RegrIntercept", "RegrR2", "RegrCount", "RegrAvgx", "RegrAvgy", "RegrSxx",
    "RegrSyy", "RegrSxy",
    # window functions
    "RowNumber", "Rank", "DenseRank", "PercentRank", "CumeDist", "Ntile", "Lag", "Lead",
    "FirstValue", "LastValue", "NthValue",
    # math
    "Abs", "Round", "Floor", "Ceil", "Sqrt", "Cbrt", "Ln", "Log", "Exp", "Pow", "Sign",
    "Trunc", "Pi", "Rand", "Degrees", "Radians", "Acos", "Acosh", "Asin", "Asinh", "Atan",
    "Atan2", "Atanh", "Cos", "Cosh", "Cot", "Sin", "Sinh", "Tan", "Tanh", "IsNan", "IsInf",
    "Factorial", "WidthBucket",
    # strings
    "Length", "Lower", "Upper", "Trim", "Substring", "Left", "Right", "Concat", "ConcatWs",
    "Replace", "RegexpReplace", "RegexpLike", "RegexpILike", "RegexpExtract",
    "RegexpCount", "RegexpInstr", "RegexpFullMatch", "SplitPart", "StrPosition", "Reverse",
    "Repeat", "Pad", "Space", "Initcap", "Ascii", "Unicode", "Chr", "Translate",
    "Levenshtein", "Soundex", "StartsWith", "EndsWith", "Contains", "Hex", "Unhex", "MD5",
    "SHA", "SHA2", "ByteLength", "BitLength",
    # dates and times
    "CurrentDate", "CurrentTime", "CurrentTimestamp", "CurrentDatetime", "Localtime",
    "Localtimestamp", "Date", "Datetime", "Time", "Timestamp", "DateTrunc",
    "TimestampTrunc", "DatetimeTrunc", "TimeTrunc", "DateAdd", "DateSub", "DateDiff",
    "DatetimeAdd", "DatetimeSub", "DatetimeDiff", "TimestampAdd", "TimestampSub",
    "TimestampDiff", "TimeAdd", "TimeSub", "TimeDiff", "TsOrDsAdd", "TsOrDsDiff",
    "TimeToStr", "StrToTime", "StrToDate", "TsOrDsToDate", "TsOrDsToTimestamp",
    "TsOrDsToDatetime", "TsOrDsToTime", "DateStrToDate", "TimeStrToTime", "TimeStrToDate",
    "UnixToTime", "TimeToUnix", "StrToUnix", "Extract", "Year", "Quarter", "Month", "Week",
    "WeekOfYear", "Day", "DayOfWeek", "DayOfWeekIso", "DayOfMonth", "DayOfYear", "Hour",
    "Minute", "Second", "LastDay", "DateFromParts", "Dayname", "Monthname", "AddMonths",
    "MonthsBetween", "DateBin", "MakeInterval", "ToChar", "ToNumber",
    # JSON values
    "JSONExtract", "JSONExtractScalar", "JSONBExtract", "JSONBExtractScalar", "ParseJSON",
    "JSONType", "JSONArrayAgg",
)  # fmt: skip
"""Typed functions every dialect allows: standard SQL that reads, never writes, and whose
result size ``warded.sql.sizes`` models."""

_TYPED_FORMAT: Final = ("Format", "Typeof", "Uuid")
"""SQLite and DuckDB extras. ``format``/``printf`` format strings are parsed exactly by
the size rules for these two dialects only."""

_TYPED_NESTED: Final = (
    "Array", "Struct", "ArrayAgg", "ArraySize", "ArrayContains", "ArrayToString",
    "ArrayDistinct", "ArraySort", "ArraySlice", "ArrayConcat", "ArrayFilter", "Transform",
    "StructExtract", "Split", "StringToArray", "Flatten", "MapKeys", "MapValues",
    "JSONObject", "JSONArray", "JSONFormat", "JSONKeys", "First", "Last", "ToBase64",
    "FromBase64",
)  # fmt: skip
"""DuckDB extras: lists, structs, maps, lambdas and JSON builders (the canonical dialect
and the federation engine)."""


def _typed(*groups: tuple[str, ...]) -> frozenset[type[exp.Expr]]:
    """SQLGlot classes by name; a name this SQLGlot release does not define is skipped
    (an allow-list may only shrink by that)."""
    out: set[type[exp.Expr]] = set()
    for group in groups:
        for name in group:
            cls = getattr(exp, name, None)
            if isinstance(cls, type) and issubclass(cls, exp.Func):
                out.add(cls)
    return frozenset(out)


TYPED_ALLOWED: Final[Mapping[str, frozenset[type[exp.Expr]]]] = {
    "sqlite": _typed(_TYPED_CORE, _TYPED_FORMAT),
    "duckdb": _typed(_TYPED_CORE, _TYPED_FORMAT, _TYPED_NESTED),
    "postgres": _typed(_TYPED_CORE),
    "mysql": _typed(_TYPED_CORE),
    "snowflake": _typed(_TYPED_CORE),
    "bigquery": _typed(_TYPED_CORE),
    "databricks": _typed(_TYPED_CORE),
}
"""Exact SQLGlot function classes callers may use, per dialect. Subclasses are not
implied: each class is reviewed on its own."""


def typed_allowed(dialect: str) -> frozenset[type[exp.Expr]]:
    """The typed allow-list of ``dialect`` (empty for a dialect without one)."""
    return TYPED_ALLOWED.get(dialect, frozenset())


ROW_GENERATORS: Final = (
    "GenerateSeries", "ExplodingGenerateSeries", "GenerateDateArray",
    "GenerateTimestampArray", "GenerateTable", "Generator", "Explode", "Posexplode",
    "PosexplodeOuter", "_ExplodeOuter", "Unnest", "Inline", "Stack", "SplitToTable",
    "StrtokSplitToTable", "Seq1", "Seq2", "Seq4", "Seq8", "XMLTable", "JSONTable",
    "OpenJSON", "Zipf", "GapFill",
)  # fmt: skip
"""Typed functions that produce rows, or a list that ``unnest`` turns into rows. None is
on an allow-list; rendered backend SQL is checked for them too."""

ROW_GENERATOR_NAMES: Final = frozenset(
    {"range", "generate_series", "unnest", "explode", "repeat_row", "json_each", "json_tree"}
)
"""Lower-cased untyped names of row generators, for the rendered-SQL check."""

# --------------------------------------------------------------------------- untyped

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
        "ascii", "chr", "lcase", "ucase", "soundex", "levenshtein",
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
        "format", "printf",
    }
)  # fmt: skip

_DUCKDB: Final = frozenset(
    {
        "format", "printf",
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
    """Return the offending function name if ``node`` is not allowed, else None. Only
    functions on an allow-list of ``dialect`` pass (default deny)."""
    names = function_names(node)
    shown = names[-1]
    if _name_denied(names):
        return shown
    if in_from:
        allowed = TABLE_FUNCTIONS_ALLOWED.get(dialect, frozenset())
        return None if any(n in allowed for n in names) else shown
    if isinstance(node, exp.Anonymous):
        return None if names[0] in ANONYMOUS_ALLOWED.get(dialect, frozenset()) else shown
    if type(node) in denied_typed() or type(node) not in typed_allowed(dialect):
        return shown
    return None


def row_generator(node: exp.Expr) -> str | None:
    """The name of a row generator or table function ``node`` is, if it is one: a
    typed generator class anywhere, an untyped generator name anywhere, or any function
    used as a table (FROM/JOIN position)."""
    if type(node).__name__ in ROW_GENERATORS:
        return function_names(node)[-1]
    if isinstance(node, exp.Anonymous) and node.name.lower() in ROW_GENERATOR_NAMES:
        return node.name.lower()
    if isinstance(node, exp.Func) and node.arg_key == "this":
        parent = node.parent
        if isinstance(parent, (exp.Table, exp.From, exp.Join, exp.Lateral)):
            return function_names(node)[-1]
    return None
