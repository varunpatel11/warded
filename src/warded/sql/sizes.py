"""Upper bounds on the size of every value a query builds. Owner: WP-2.

The guard refuses SQL that could make a backend build a huge value (LIMIT_EXCEEDED),
from the SQL alone, before anything runs. This is defence in depth, not the guarantee:
the bound cannot know how large stored values are or how many rows an aggregate really
reads. What stops a query that gets past it is containment: every query runs in a
sandbox worker with a memory limit and a hard deadline (``warded.exec.sandbox``).

Model
-----

Every expression gets an upper bound ``Size(chars, data)``: its value holds at most
``chars`` characters that come from literals, plus ``data`` copies of values the query
reads. A value read is one stored value (one column of one row).

- Literals count their length; NULL, booleans, numbers, dates and other fixed-size
  results count ``FIXED_CHARS``.
- A column of a table counts one data unit. A column of a CTE, derived table, VALUES
  list, set operation or subquery counts the bound of the projection it names, so a
  value built in one scope keeps its size in every scope that reads it. CTE names are
  resolved exactly as the binder resolves them (``warded.sql.scoping``).
- Builders add or multiply: concatenation adds its inputs; ``repeat`` multiplies by its
  count; ``lpad``/``rpad``/``space`` produce their length; ``format``/``printf`` add
  their format text, every literal width and precision and room for each conversion
  (the format string is parsed completely, and one the parser cannot read is refused);
  ``replace``/``regexp_replace`` multiply by the replacement when it can be longer than
  the text it replaces; ``array_to_string`` and ``list_aggregate`` multiply by their
  separator; encoders (``hex``, ``to_base64``, ``to_json``, text casts, ...) multiply by
  a small constant. Counts, lengths, widths and format strings must be literals.
- Lists: a list whose bound is ``s`` holds at most ``s + 1`` elements. Every element of
  a list literal and every row of a list aggregate counts at least one unit, a split
  counts its text, ``flatten`` adds one unit per inner list and ``list_concat`` one per
  list it joins, so the count stays within the bound. ``list_transform`` maps each
  element to its lambda's value: what an element becomes is bounded by the lambda's
  value over the whole list, and what the lambda adds whatever the element holds (its
  body sized with the parameters bound to an empty element) multiplies by the element
  count (security review 4: a lambda that ignored its element was counted once).
- String and list aggregates multiply what one row contributes, literal text and data
  units alike, by ``ROWS_PER_GROUP`` (a nominal group size). An aggregate of an
  aggregate therefore multiplies twice, through any CTE, derived table or recursion.
- A function without a size rule here has no bound and is refused: every function on an
  allow-list of ``warded.sql.functions`` has a rule (a test checks it).
- A recursive CTE is iterated to a fixed point: a recursive term that still grows a
  column after ``_RECURSION_ROUNDS`` rounds (``s || s``, ``s || 'x'``, ``repeat(s, 2)``,
  ``string_agg(s)``) has no bound. Bounding the value in the term
  (``left(s || 'x', 100)``) is accepted.
- Multiplying two sizes that both depend on the data has no bound; neither has a string
  or list aggregate used as a window function (it builds one aggregate per row).

Every node is checked, not only the values a query returns, so a value consumed inside
the query (``length(string_agg(...))``) is bounded too. ``oversized_value`` reports the
first value whose bound exceeds ``MAX_SIZED_ARGUMENT`` characters or ``MAX_DATA_UNITS``
data units, or that has no bound.

Not covered here (docs/DESIGN.md section 12.4): the size of the stored values and how
many rows an aggregate reads. The sandbox's memory limit and deadline, the row caps, the
statement timeout and ``max_value_bytes`` bound those.
"""

from __future__ import annotations

from collections import ChainMap
from collections.abc import Callable, Iterator, MutableMapping, Sequence
from dataclasses import dataclass
from typing import Final

from sqlglot import exp
from sqlglot.dialects.dialect import Dialect

from warded.sql.functions import function_names
from warded.sql.scoping import cte_definition

__all__ = [
    "FIXED_CHARS",
    "MAX_DATA_UNITS",
    "MAX_SIZED_ARGUMENT",
    "ROWS_PER_GROUP",
    "Oversized",
    "Size",
    "models_class",
    "oversized_value",
    "tracked_name",
]

MAX_SIZED_ARGUMENT: Final = 1_000_000
"""Most characters from literals a value may hold, whatever the nesting or scope."""

MAX_DATA_UNITS: Final = 10_000
"""Most copies of values read a single value may hold: one string or list aggregate
(``ROWS_PER_GROUP`` rows) over an expression of up to ten values, never an aggregate of
an aggregate."""

ROWS_PER_GROUP: Final = 1_000
"""Nominal rows a string or list aggregate concatenates. It multiplies both the literal
text and the data units one row contributes."""

FIXED_CHARS: Final = 64
"""Characters of a fixed-size result: a number, boolean, date, hash or UUID."""

_ROW_UNITS: Final = 64
"""Data units of a whole-row reference to a table (``SELECT t FROM t``)."""

_RECURSION_ROUNDS: Final = 4
_TEXT_CAST_GROWTH: Final = 6  # a list, struct or blob rendered as text
_JSON_GROWTH: Final = 6  # JSON escaping: a control character becomes \u00XX
_DATE_FORMAT_GROWTH: Final = 16  # a format directive such as %A renders up to ~10 chars
_CONVERSION_CHARS: Final = 400  # one printf conversion of a number: %f of 1e308 is 316
_QUOTE_GROWTH: Final = 2  # SQLite %q/%Q/%w double every quote


# =========================================================================== sizes


@dataclass(frozen=True, slots=True)
class Size:
    """An upper bound: ``chars`` characters from literals plus ``data`` values read."""

    chars: int = 0
    data: int = 0

    def __add__(self, other: Size) -> Size:
        return Size(self.chars + other.chars, self.data + other.data)

    def times(self, factor: int) -> Size:
        return Size(self.chars * factor, self.data * factor)

    def join(self, other: Size) -> Size:
        """The smallest bound covering both (component-wise maximum)."""
        return Size(max(self.chars, other.chars), max(self.data, other.data))

    def within(self, other: Size) -> bool:
        return self.chars <= other.chars and self.data <= other.data


ZERO: Final = Size()
DATA: Final = Size(0, 1)
FIXED: Final = Size(FIXED_CHARS, 0)
ONE: Final = Size(1, 0)


def _sum(sizes: Iterator[Size] | Sequence[Size]) -> Size:
    total = ZERO
    for size in sizes:
        total = total + size
    return total


def _join(sizes: Iterator[Size] | Sequence[Size]) -> Size:
    out = ZERO
    for size in sizes:
        out = out.join(size)
    return out


def _element(size: Size) -> Size:
    """One element of a list: at least one character, so a list's bound also bounds how
    many elements it holds (an empty string or list is still an element). It grows with
    ``size``, as every rule here does."""
    return Size(max(size.chars, 1), size.data)


@dataclass(frozen=True, slots=True)
class Oversized:
    """A value the query may build beyond a bound, or whose size has no bound."""

    node: exp.Expr
    function: str
    size: int | None  # characters from literals, when that bound is exceeded
    data_units: int | None  # values read, when that bound is exceeded
    reason: str  # "too large", "too many values read", or why there is no bound


class _RefusedError(Exception):
    def __init__(self, node: exp.Expr, reason: str, size: Size | None = None) -> None:
        super().__init__(reason)
        self.node = node
        self.reason = reason
        self.size = size


def _product(node: exp.Expr, a: Size, b: Size) -> Size:
    """Bound of ``a`` copies of something of size ``b`` (both treated as counts)."""
    if a.data and b.data:
        raise _RefusedError(node, "it multiplies two values whose sizes both depend on the data")
    return Size(a.chars * b.chars, a.chars * b.data + a.data * b.chars)


# =========================================================================== outputs


@dataclass(frozen=True, slots=True)
class _Outputs:
    """Bounds of a query's output columns, by position. ``star`` bounds columns whose
    names and positions are unknown (a ``*`` over a table)."""

    names: tuple[str | None, ...]
    sizes: tuple[Size, ...]
    star: Size | None = None

    def renamed(self, columns: Sequence[str]) -> _Outputs:
        if self.star is not None or not columns:
            return self
        names = tuple(
            columns[i].lower() if i < len(columns) else n for i, n in enumerate(self.names)
        )
        return _Outputs(names, self.sizes)

    def named(self, name: str) -> Size | None:
        lowered = name.lower()
        hits = [s for n, s in zip(self.names, self.sizes, strict=True) if n == lowered]
        if self.star is not None:
            hits.append(self.star)
        return _join(hits) if hits else None

    def every(self) -> Size:
        return _join([*self.sizes, *([self.star] if self.star is not None else [])])

    def total(self) -> Size:
        star = self.star.times(_ROW_UNITS) if self.star is not None else ZERO
        return _sum(self.sizes) + star

    def joined(self, other: _Outputs) -> _Outputs:
        if self.star is not None or other.star is not None or len(self.sizes) != len(other.sizes):
            return _Outputs(self.names, self.sizes, self.every().join(other.every()))
        sizes = tuple(a.join(b) for a, b in zip(self.sizes, other.sizes, strict=True))
        return _Outputs(self.names, sizes)

    def within(self, other: _Outputs) -> bool:
        if self.star is not None or other.star is not None or len(self.sizes) != len(other.sizes):
            return self.every().within(other.every())
        return all(a.within(b) for a, b in zip(self.sizes, other.sizes, strict=True))


# =========================================================================== format strings

_PRINTF_FLAGS: Final = frozenset("-+ #0',!")
_PRINTF_LENGTHS: Final = ("hh", "ll", "h", "l", "L", "j", "z", "t")
_PRINTF_CONVERSIONS: Final = frozenset("diouxXeEfFgGaAcspnqQwz")
_PRINTF_QUOTING: Final = frozenset("qQw")
_FMT_ALIGN: Final = frozenset("<>^=")
_FMT_TYPES: Final = frozenset("aAbBcdeEfFgGosxXp?")
_MAX_LITERAL_DIGITS: Final = 9  # a longer width is over any bound anyway


@dataclass(frozen=True, slots=True)
class _FormatSpec:
    """What a format string adds to the values it formats."""

    widths: int  # every literal width and precision, summed
    conversions: int  # number of conversions (each formats one value)
    dynamic: bool  # a width or precision is taken from an argument
    quoting: bool  # a SQLite %q, %Q or %w conversion (doubles quotes)


class _UnreadableError(Exception):
    """A format string the parser cannot read completely."""


class _Cursor:
    def __init__(self, text: str) -> None:
        self.text = text
        self.i = 0

    def peek(self, offset: int = 0) -> str:
        j = self.i + offset
        return self.text[j] if j < len(self.text) else ""

    def digits(self) -> int | None:
        """A run of digits as a number, or None when there is none."""
        start = self.i
        while self.peek().isdigit():
            self.i += 1
        run = self.text[start : self.i]
        if not run:
            return None
        return int(run) if len(run) <= _MAX_LITERAL_DIGITS else MAX_SIZED_ARGUMENT + 1

    def positional(self) -> None:
        """Skip an argument index written as ``<digits>$`` (``%1$s``, ``%*2$d``)."""
        start = self.i
        if self.digits() is not None and self.peek() == "$":
            self.i += 1
            return
        self.i = start


def _printf_spec(text: str) -> _FormatSpec:
    """Parse a printf format string (C, SQLite and DuckDB syntax) completely:
    ``%[index$][flags][width|*[index$]][.precision|.*[index$]][length]conversion``.
    Raises ``_UnreadableError`` for anything else, such as a trailing ``%`` or an unknown
    conversion, so no width can hide in syntax the model does not read."""
    cur = _Cursor(text)
    widths = conversions = 0
    dynamic = quoting = False
    while cur.i < len(text):
        if cur.peek() != "%":
            cur.i += 1
            continue
        cur.i += 1
        if cur.peek() == "%":
            cur.i += 1
            continue
        cur.positional()
        while cur.peek() and cur.peek() in _PRINTF_FLAGS:
            cur.i += 1
        for part in ("width", "precision"):
            if part == "precision":
                if cur.peek() != ".":
                    break
                cur.i += 1
            if cur.peek() == "*":
                cur.i += 1
                cur.positional()
                dynamic = True
            else:
                widths += cur.digits() or 0
        for length in _PRINTF_LENGTHS:  # a length modifier only before a conversion
            after = cur.i + len(length)
            if (
                text.startswith(length, cur.i)
                and after < len(text)
                and text[after] in _PRINTF_CONVERSIONS
            ):
                cur.i = after
                break
        conversion = cur.peek()
        if not conversion or conversion not in _PRINTF_CONVERSIONS:
            raise _UnreadableError(f"unknown conversion at position {cur.i}")
        cur.i += 1
        conversions += 1
        quoting = quoting or conversion in _PRINTF_QUOTING
    return _FormatSpec(widths, conversions, dynamic, quoting)


def _fmt_spec(text: str) -> _FormatSpec:
    """Parse a DuckDB ``format`` string ({fmt} brace syntax) completely:
    ``{[index]}`` or ``{[index]:[[fill]align][sign][#][0][width][.precision][L][type]}``,
    where width and precision may be ``{[index]}``; ``{{`` and ``}}`` are literal braces.
    Raises ``_UnreadableError`` for anything else."""
    cur = _Cursor(text)
    widths = conversions = 0
    dynamic = False
    while cur.i < len(text):
        char = cur.peek()
        if char == "}":
            if cur.peek(1) != "}":
                raise _UnreadableError(f"unmatched '}}' at position {cur.i}")
            cur.i += 2
            continue
        if char != "{":
            cur.i += 1
            continue
        if cur.peek(1) == "{":
            cur.i += 2
            continue
        cur.i += 1
        cur.digits()  # an argument index
        if cur.peek() == ":":
            cur.i += 1
            if cur.peek(1) and cur.peek(1) in _FMT_ALIGN and cur.peek() not in "{}":
                cur.i += 2  # fill and align
            elif cur.peek() and cur.peek() in _FMT_ALIGN:
                cur.i += 1
            if cur.peek() and cur.peek() in "+- ":
                cur.i += 1
            if cur.peek() == "#":
                cur.i += 1
            if cur.peek() == "0":
                cur.i += 1
            for part in ("width", "precision"):
                if part == "precision":
                    if cur.peek() != ".":
                        break
                    cur.i += 1
                if cur.peek() == "{":
                    cur.i += 1
                    cur.digits()
                    if cur.peek() != "}":
                        raise _UnreadableError(f"unclosed width at position {cur.i}")
                    cur.i += 1
                    dynamic = True
                else:
                    widths += cur.digits() or 0
            if cur.peek() == "L":
                cur.i += 1
            if cur.peek() and cur.peek() in _FMT_TYPES:
                cur.i += 1
        if cur.peek() != "}":
            raise _UnreadableError(f"unreadable replacement field at position {cur.i}")
        cur.i += 1
        conversions += 1
    return _FormatSpec(widths, conversions, dynamic, quoting=False)


# =========================================================================== size rules


def _classes(*names: str) -> tuple[type[exp.Expr], ...]:
    """SQLGlot classes by name, skipping names this SQLGlot release does not define."""
    found = (getattr(exp, n, None) for n in names)
    return tuple(c for c in found if isinstance(c, type) and issubclass(c, exp.Expr))


_STRUCTURAL: Final = _classes(
    "Identifier", "Table", "TableAlias", "DataType", "From", "Join", "Where", "Having",
    "Group", "Qualify", "Limit", "Offset", "Fetch", "Lateral", "With", "CTE", "WindowSpec",
    "Var", "Star", "Interval", "Lambda", "Ordered", "PropertyEQ", "Kwarg", "Slice",
)  # fmt: skip
"""Nodes that are not values themselves (their value children are sized on their own)."""

_STRING_LITERALS: Final = _classes(
    "HexString", "BitString", "ByteString", "RawString", "National", "UnicodeString"
)

_PASS_THROUGH: Final = _classes(
    "Alias", "Paren", "Window", "Filter", "Order", "IgnoreNulls", "RespectNulls", "Collate",
    "Bracket", "Dot", "Neg",
)  # fmt: skip
"""Nodes whose value is their ``this`` (or a part of it)."""

_FIXED_NODES: Final = _classes(
    # predicates, logic and arithmetic produce booleans and numbers
    "Predicate", "Connector", "Not", "Add", "Sub", "Mul", "Div", "IntDiv", "Mod", "Pow",
    "BitwiseAnd", "BitwiseOr", "BitwiseXor", "BitwiseNot", "BitwiseLeftShift",
    "BitwiseRightShift", "SafeDivide", "SafeAdd", "SafeSubtract", "SafeMultiply",
    # numeric and boolean functions and aggregates
    "Count", "Sum", "Avg", "Stddev", "StddevPop", "StddevSamp", "Variance", "VariancePop",
    "Corr", "CovarPop", "CovarSamp", "ApproxDistinct",
    "Length", "BitLength", "ArraySize", "Cardinality", "MapSize", "StrPosition",
    "Levenshtein", "JarowinklerSimilarity", "Soundex", "Ascii", "Unicode", "Abs", "Round",
    "Floor", "Ceil", "Sqrt", "Cbrt", "Ln", "Log", "Exp", "Sign", "Rand", "Randn",
    "RowNumber", "Rank", "DenseRank", "PercentRank", "CumeDist", "Ntile", "RegexpLike",
    "RegexpILike", "RegexpCount", "RegexpInstr", "RegexpFullMatch", "StartsWith",
    "EndsWith", "Contains", "ArrayContains", "ArrayContainsAll", "ArrayOverlaps",
    "ArrayPosition", "ArrayAll", "ArrayAny", "IsNan", "IsInf", "ToNumber", "BitwiseCount",
    "Getbit", "EqualNull", "CheckJson", "JSONType", "WidthBucket", "CosineDistance",
    "DotProduct", "EuclideanDistance", "ManhattanDistance", "Typeof", "Uuid", "MD5",
    "MD5Digest", "SHA", "SHA2", "SHA2Digest", "StandardHash", "Hash", "LogicalAnd",
    "LogicalOr", "ArrayUniqueAgg", "Acos", "Acosh", "Asin", "Asinh", "Atan", "Atan2",
    "Atanh", "Cos", "Cosh", "Cot", "Sin", "Sinh", "Tan", "Tanh", "Degrees", "Radians",
    "Factorial", "Trunc", "Kurtosis", "Skewness", "CountIf", "BitwiseAndAgg",
    "BitwiseOrAgg", "BitwiseXorAgg", "ByteLength", "FindInSet", "ApproxCountDistinct",
    "Pi", "Grouping", "RegrSlope", "RegrIntercept", "RegrR2", "RegrCount", "RegrAvgx",
    "RegrAvgy", "RegrSxx", "RegrSyy", "RegrSxy",
    # dates and times
    "DateDiff", "DateAdd", "DateSub", "DatetimeAdd", "DatetimeSub", "DatetimeDiff",
    "TimestampAdd", "TimestampSub", "TimestampDiff", "TimeAdd", "TimeSub", "TimeDiff",
    "TsOrDsAdd", "TsOrDsDiff", "DateTrunc", "TimestampTrunc", "DatetimeTrunc", "TimeTrunc",
    "Extract", "DateFromParts", "TimeFromParts", "TimestampFromParts", "CurrentDate",
    "CurrentTime", "CurrentTimestamp", "CurrentDatetime", "StrToTime", "StrToDate",
    "StrToUnix", "TimeToUnix", "UnixToTime", "TsOrDsToDate", "DateStrToDate",
    "TimeStrToTime", "TimeStrToDate", "TimeStrToUnix", "Date", "Datetime", "DateBin",
    "LastDay", "AddMonths", "MonthsBetween", "NextDay", "PreviousDay", "DayOfWeek",
    "DayOfWeekIso", "DayOfMonth", "DayOfYear", "WeekOfYear", "Year", "Quarter", "Month",
    "Week", "Day", "Hour", "Minute", "Second", "TimeSlice", "Exists", "Dayname",
    "Monthname", "JustifyDays", "JustifyHours", "JustifyInterval", "MakeInterval",
    "Localtimestamp", "Localtime", "ToDays", "WeekStart", "TsOrDsToTimestamp",
    "TsOrDsToDatetime", "TsOrDsToTime", "UnixToTimeStr", "Timestamp", "Time", "UnixDate",
    "UnixSeconds", "UnixMillis", "UnixMicros", "TimestampFromUnix", "DateToDi", "DiToDate",
)  # fmt: skip
"""Nodes whose result has a fixed, small size whatever their inputs."""

_PICK: Final = _classes(
    "Coalesce", "Nullif", "Greatest", "Least", "Max", "Min", "AnyValue", "First", "Last",
    "ArgMax", "ArgMin", "Mode", "Median", "PercentileDisc", "Lag", "Lead", "FirstValue",
    "LastValue", "NthValue", "Nvl2", "Elt",
)  # fmt: skip
"""Functions whose result is one of their inputs (``Case``/``If`` are handled apart)."""

_PART: Final = _classes(
    "Trim", "Reverse", "Translate", "SplitPart", "Split", "RegexpSplit", "StringToArray",
    "RegexpExtract", "RegexpSubstr", "RegexpExtractAll", "JSONExtract", "JSONExtractScalar",
    "JSONBExtract", "JSONBExtractScalar", "JSONExtractArray", "JSONValueArray",
    "StructExtract", "ArraySlice", "ArrayDistinct", "ArraySort", "ArrayReverse",
    "ArrayCompact", "ArrayRemove", "ArrayFilter", "ArrayFirst", "ArrayLast", "ArrayMax",
    "ArrayMin", "ArrayExcept", "Explode", "Posexplode", "Unnest", "MapKeys",
    "MapValues", "JSONKeys", "Unhex", "FromBase64", "FromBase32", "Base64DecodeString",
    "Base64DecodeBinary", "TryBase64DecodeString", "TryBase64DecodeBinary",
    "HexDecodeString", "TryHexDecodeString", "TryHexDecodeBinary", "ParseJSON", "Lower",
    "Upper", "Initcap", "StrToMap", "MapFromEntries", "ToArray", "JSONRemove", "JSONValue",
    "JSONKeysAtDepth",
)  # fmt: skip
"""Functions whose result is at most the size of their first input."""

_SUM: Final = _classes(
    "Concat", "DPipe", "Struct", "Map", "VarMap", "ArrayAppend", "ArrayPrepend",
    "ArrayInsert", "ArrayUnion", "ArrayIntersect", "MapCat", "Tuple", "Overlay", "Stuff",
    "MapInsert", "ObjectInsert",
)  # fmt: skip
"""Builders whose result is at most the sum of their inputs."""

_LIST_BUILDERS: Final = _classes("Array", "List")
"""List literals: the sum of their elements, each at least one unit (``_element``)."""

_GROWTH: Final[tuple[tuple[tuple[type[exp.Expr], ...], int], ...]] = (
    (_classes("Hex", "LowerHex", "ToBase64", "ToBase32", "Base64Encode"), 2),
    (_classes("Encode", "Normalize", "Convert", "ConvertToCharset"), 4),
    (
        _classes(
            "JSONObject",
            "JSONArray",
            "JSONFormat",
            "JSONSet",
            "JSONArrayAppend",
            "JSONArrayInsert",
            "XMLElement",
        ),
        _JSON_GROWTH,
    ),
)
"""Encoders: the result is at most a constant factor times their inputs."""

_TO_TEXT: Final = _classes("TimeToStr", "ToChar", "UnixToStr", "NumberToStr", "TimeToTimeStr")
"""Formatters whose result is at most ``_DATE_FORMAT_GROWTH`` times their format."""

_AGGREGATES: Final = _classes(
    "GroupConcat", "ArrayAgg", "ArrayConcatAgg", "ArrayUnionAgg", "JSONArrayAgg",
    "JSONObjectAgg", "JSONBObjectAgg", "ObjectAgg",
)  # fmt: skip
"""String and list aggregates (one value per group, built from every row)."""

_JSON_AGGREGATES: Final = _classes("JSONArrayAgg", "JSONObjectAgg", "JSONBObjectAgg")

_QUANTILES: Final = _classes("ApproxQuantile", "PercentileCont", "Quantile")
"""Quantile aggregates: one number per quantile fraction written in the SQL (a fraction
or a list of literal fractions)."""

_BUILDERS: Final = _classes(
    "Repeat", "Pad", "Space", "Format", "ConcatWs", "Replace", "RegexpReplace",
    "ArrayToString", "Transform", "Substring", "Left", "Right", "Chr", "Case", "If", "Cast",
    "TryCast", "Flatten", "ArrayConcat",
)  # fmt: skip
"""Functions with a size rule of their own in ``_Sizer._function``."""


def models_class(cls: type[exp.Expr]) -> bool:
    """True when the size of the typed function ``cls`` is modelled here. A function
    without a model is refused (no bound), so every allowed class must be modelled."""
    groups = (
        _PASS_THROUGH, _AGGREGATES, _QUANTILES, _BUILDERS, _FIXED_NODES, _PICK, _PART, _SUM,
        _LIST_BUILDERS, _TO_TEXT, *(classes for classes, _ in _GROWTH),
    )  # fmt: skip
    return any(issubclass(cls, group) for group in groups)


_NUMERIC_TYPES: Final = (
    exp.DataType.NUMERIC_TYPES | exp.DataType.TEMPORAL_TYPES | {exp.DataType.Type.BOOLEAN}
)

# Untyped (``exp.Anonymous``) functions, by lower-cased name. Every name on an allow-list
# in ``warded.sql.functions`` is listed in exactly one of these sets (a test checks it).
_ANON_FIXED: Final = frozenset(
    {
        "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "cbrt", "ceil",
        "ceiling", "cos", "cosh", "cot", "degrees", "exp", "floor", "ln", "log", "log10",
        "log2", "mod", "pi", "pow", "power", "radians", "sin", "sinh", "sqrt", "tan",
        "tanh", "trunc", "isnan", "isinf", "isfinite", "gcd", "lcm", "factorial", "even",
        "bit_count", "char_length", "character_length", "octet_length", "position",
        "strpos", "starts_with", "ends_with", "contains", "ascii", "soundex",
        "levenshtein", "jaro_similarity", "jaro_winkler_similarity", "hamming", "editdist3",
        "bool_and", "bool_or", "every", "count_if", "product", "stddev", "stddev_pop",
        "stddev_samp", "var_pop", "var_samp", "variance", "corr", "covar_pop", "covar_samp",
        "percentile_cont", "quantile_cont", "approx_count_distinct", "approx_quantile",
        "kurtosis", "skewness", "entropy", "row_number", "rank", "dense_rank",
        "percent_rank", "cume_dist", "ntile", "date_part", "datepart", "date_diff",
        "datediff", "date_add", "date_sub", "dateadd", "datesub", "extract", "year",
        "month", "day", "hour", "minute", "second", "quarter", "week", "weekofyear",
        "dayofweek", "dayofmonth", "dayofyear", "isodow", "isoyear", "weekday", "yearweek",
        "last_day", "monthname", "dayname", "make_date", "make_time", "make_timestamp",
        "age", "to_date", "to_timestamp", "to_number", "epoch", "epoch_ms", "time_bucket",
        "now", "today", "current_date", "json_array_length", "json_type", "json_valid",
        "regexp_matches", "regexp_like", "regexp_full_match", "regexp_count",
        "regexp_instr", "unicode", "instr", "date", "datetime", "julianday", "time",
        "unixepoch", "timediff", "total", "typeof", "sign", "subtype", "strptime",
        "list_contains", "list_has", "list_position", "array_length", "array_contains",
        "array_position", "len", "hash", "date_trunc", "datetrunc", "epoch_us", "epoch_ns",
        "make_timestamptz", "timezone", "to_days", "to_hours", "to_minutes", "to_seconds",
        "to_months", "to_years", "to_weeks", "nextafter", "fsum", "sumkahan", "favg",
        "bit_and", "bit_or", "bit_xor", "uuid", "gen_random_uuid", "century", "decade",
        "millennium", "microsecond", "millisecond", "era", "julian", "current_localtime",
        "current_localtimestamp", "cardinality", "prefix", "suffix", "justify_days",
        "justify_hours", "justify_interval", "make_interval", "clock_timestamp",
        "statement_timestamp", "transaction_timestamp", "array_positions", "md5",
        "num_nonnulls", "num_nulls", "width_bucket", "scale", "div", "str_to_date",
        "makedate", "maketime", "period_add", "period_diff", "timestampdiff",
        "timestampadd", "from_days", "unix_timestamp", "from_unixtime", "field",
        "find_in_set", "locate", "conv", "bin", "oct", "like", "list_unique",
    }
)  # fmt: skip
_ANON_PICK: Final = frozenset(
    {
        "greatest", "least", "ifnull", "nullif", "nvl", "nvl2", "iif", "coalesce", "if",
        "median", "mode", "any_value", "arg_max", "arg_min", "max_by", "min_by",
        "percentile_disc", "quantile", "quantile_disc", "lag", "lead", "first_value",
        "last_value", "nth_value", "first", "last", "likely", "unlikely", "likelihood",
        "elt",
    }
)  # fmt: skip
_ANON_PART: Final = frozenset(
    {
        "ltrim", "rtrim", "btrim", "left", "right", "reverse", "split_part", "translate",
        "initcap", "lcase", "ucase", "json_extract", "json_extract_path",
        "json_extract_path_text", "json_extract_string", "json_value", "json_keys",
        "json_remove", "json", "regexp_extract", "regexp_split_to_array", "regexp_substr",
        "list_extract", "list_distinct", "list_sort", "list_reverse_sort", "list_slice",
        "list_filter", "array_slice", "string_split", "str_split", "string_to_array",
        "struct_extract", "map_keys", "map_values", "map_extract", "element_at",
        "from_base64", "url_decode", "unhex", "substr", "mid", "convert_from",
    }
)  # fmt: skip
_ANON_SUM: Final = frozenset(
    {"concat", "struct_pack", "struct_insert", "row", "map", "json_patch"}
)  # fmt: skip
_ANON_LISTS: Final = frozenset({"list_value", "array_value"})  # list literals
_ANON_LIST_JOINS: Final = frozenset({"list_concat", "array_concat", "array_cat"})
_ANON_GROWTH: Final[dict[str, int]] = {
    "hex": 2,
    "base64": 2,
    "to_base64": 2,
    "url_encode": 3,
    "quote": 3,
    "encode": 4,
    "convert_to": 4,
    "json_quote": _JSON_GROWTH,
    "to_json": _JSON_GROWTH,
    "array_to_json": _JSON_GROWTH,
    "json_object": _JSON_GROWTH,
    "json_array": _JSON_GROWTH,
    "json_build_object": _JSON_GROWTH,
    "json_build_array": _JSON_GROWTH,
    "json_insert": _JSON_GROWTH,
    "json_replace": _JSON_GROWTH,
    "json_set": _JSON_GROWTH,
}
_ANON_TO_TEXT: Final = frozenset({"strftime", "to_char", "date_format"})
_ANON_AGGREGATES: Final[dict[str, int]] = {
    "string_agg": 1,
    "group_concat": 1,
    "listagg": 1,
    "array_agg": 1,
    "list": 1,
    "histogram": 1,
    "json_group_array": _JSON_GROWTH,
    "json_group_object": _JSON_GROWTH,
}
_ANON_JOIN: Final = frozenset({"array_to_string", "list_aggregate", "concat_ws"})
_ANON_BUILDERS: Final = frozenset(
    {
        "repeat", "lpad", "rpad", "space", "format", "printf", "replace", "regexp_replace",
        "flatten",
    }
)  # fmt: skip
_ANON_LAMBDA_MAP: Final = frozenset({"list_transform", "array_transform", "list_apply"})
_ANON_CHARS: Final = frozenset({"chr", "char"})  # one character per argument


def tracked_name(name: str) -> bool:
    """True when the size of the untyped function ``name`` is tracked here."""
    return (
        name in _ANON_FIXED
        or name in _ANON_PICK
        or name in _ANON_PART
        or name in _ANON_SUM
        or name in _ANON_LISTS
        or name in _ANON_LIST_JOINS
        or name in _ANON_GROWTH
        or name in _ANON_TO_TEXT
        or name in _ANON_AGGREGATES
        or name in _ANON_JOIN
        or name in _ANON_BUILDERS
        or name in _ANON_LAMBDA_MAP
        or name in _ANON_CHARS
    )


def _literal_count(node: exp.Expr | None, what: str, owner: exp.Expr) -> int:
    if isinstance(node, exp.Literal) and not node.is_string and node.this.isdigit():
        return int(node.this)
    raise _RefusedError(owner, f"the {what} must be a non-negative integer literal")


def _string_literal(node: exp.Expr | None) -> str | None:
    return node.this if isinstance(node, exp.Literal) and node.is_string else None


def _shown_name(node: exp.Expr) -> str:
    if isinstance(node, exp.DPipe):
        return "||"
    if isinstance(node, exp.Func):
        return function_names(node)[-1]
    if isinstance(node, exp.Column):
        return node.name
    return type(node).__name__.lower()


def _query_of(node: exp.Expr) -> exp.Expr:
    while isinstance(node, exp.Subquery):
        node = node.this
    return node


_NESTED: Final = (exp.Query, exp.Subquery, exp.CTE, exp.With, exp.Values)


def _owned(root: exp.Expr) -> Iterator[exp.Expr]:
    """Nodes of ``root``'s own scope in post-order (children left to right, then the
    parent). Nested queries are yielded but not entered: they are sized on their own."""
    stack: list[tuple[exp.Expr, bool]] = [(root, False)]
    while stack:
        node, expanded = stack.pop()
        if expanded:
            yield node
            continue
        stack.append((node, True))
        if node is not root and isinstance(node, _NESTED):
            continue
        children = list(node.iter_expressions())
        stack.extend((child, False) for child in reversed(children))


# =========================================================================== the sizer


class _Sizer:
    def __init__(self, dialect: str | None) -> None:
        reader = Dialect.get_or_raise(dialect) if dialect else Dialect()
        self._reader = reader
        self.bounds: MutableMapping[int, Size] = {}
        self.done: dict[int, _Outputs] = {}
        self.active: dict[int, _Outputs] = {}  # recursive CTE bodies being iterated
        self.own: dict[int, Size] = {}  # lambda -> its body's size for an empty element
        self.empty: set[int] = set()  # lambdas whose parameters are bound to nothing

    # ------------------------------------------------------------------ names

    def _norm(self, ident: exp.Expr) -> str:
        if isinstance(ident, exp.Identifier):
            return self._reader.normalize_identifier(ident.copy()).name
        return ident.name

    # ------------------------------------------------------------------ queries

    def run(self, ast: exp.Expr) -> None:
        queries = [n for n in ast.walk() if isinstance(n, (exp.Query, exp.Values))]
        for query in reversed(queries):  # inner queries first (each is memoised)
            self.outputs(query)

    def outputs(self, node: exp.Expr) -> _Outputs:
        query = _query_of(node)
        key = id(query)
        if key in self.done:
            return self.done[key]
        if key in self.active:
            return self.active[key]
        if isinstance(query, exp.SetOperation) and isinstance(query.parent, exp.CTE):
            result = self._cte_body(query, query.parent)
        elif isinstance(query, exp.SetOperation):
            result = self._set_operation(query)
        elif isinstance(query, exp.Values):
            result = self._values(query)
        elif isinstance(query, exp.Select):
            result = self._select(query)
        else:  # another query form: size its nodes, report its projections
            self._size_nodes(query)
            result = _Outputs((), (), _join(self.bounds.get(id(n), ZERO) for n in _owned(query)))
        self.done[key] = result
        return result

    def _set_operation(self, query: exp.SetOperation) -> _Outputs:
        left = self.outputs(query.this)
        right = self.outputs(query.expression)
        result = left.joined(right)
        self.active[id(query)] = result  # its ORDER BY reads these outputs
        try:
            self._size_nodes(query)
        finally:
            self.active.pop(id(query), None)
        return result

    def _cte_body(self, query: exp.SetOperation, cte: exp.CTE) -> _Outputs:
        """A CTE whose body is a set operation; when the WITH is recursive, the
        recursive term reads the CTE itself, so iterate to a fixed point."""
        with_ = cte.parent
        if not (isinstance(with_, exp.With) and with_.args.get("recursive")):
            return self._set_operation(query)
        key = id(query)
        anchor = self.outputs(query.this)
        current = anchor
        term = _query_of(query.expression)
        inner = [id(n) for n in term.walk() if isinstance(n, (exp.Query, exp.Values))]
        for _ in range(_RECURSION_ROUNDS):
            self.active[key] = current
            for k in inner:
                self.done.pop(k, None)
            try:
                grown = self.outputs(term)
            finally:
                self.active.pop(key, None)
            nxt = current.joined(grown)
            if nxt.within(current):
                self.active[key] = current
                try:
                    self._size_nodes(query)
                finally:
                    self.active.pop(key, None)
                return current
            current = nxt
        raise _RefusedError(
            _growing_projection(term, current, self),
            f"it grows in every step of the recursive CTE {cte.alias_or_name!r}, so its"
            " size has no bound (bound it, for example with left(x, 100))",
        )

    def _values(self, values: exp.Values) -> _Outputs:
        self._size_nodes(values)
        rows = [r for r in values.expressions if isinstance(r, exp.Tuple)]
        width = max((len(r.expressions) for r in rows), default=0)
        sizes = tuple(
            _join(self._of(r.expressions[i]) for r in rows if i < len(r.expressions))
            for i in range(width)
        )
        names: tuple[str | None, ...] = tuple(None for _ in range(width))
        out = _Outputs(names, sizes)
        alias = values.args.get("alias")
        if isinstance(alias, exp.TableAlias) and alias.columns:
            out = out.renamed([c.name for c in alias.columns])
        return out

    def _select(self, select: exp.Select) -> _Outputs:
        self._size_nodes(select)
        names: list[str | None] = []
        sizes: list[Size] = []
        star: Size | None = None
        for projection in select.expressions:
            if isinstance(projection, exp.Star) or (
                isinstance(projection, exp.Column) and isinstance(projection.this, exp.Star)
            ):
                expanded = self._star(select, projection)
                if isinstance(expanded, _Outputs):
                    names.extend(expanded.names)
                    sizes.extend(expanded.sizes)
                    if expanded.star is not None:
                        star = expanded.star if star is None else star.join(expanded.star)
                else:
                    star = expanded if star is None else star.join(expanded)
                continue
            names.append(projection.alias_or_name.lower() or None)
            sizes.append(self.bounds.get(id(projection), ZERO))
        return _Outputs(tuple(names), tuple(sizes), star)

    def _star(self, select: exp.Select, star: exp.Expr) -> _Outputs | Size:
        """What ``*`` or ``t.*`` expands to: the outputs of the FROM items when they are
        all queries, else a bound for every column (a table's columns are data)."""
        qualifier = star.table if isinstance(star, exp.Column) else ""
        items = [
            (alias, item)
            for alias, item in _from_items(select, self._norm)
            if not qualifier or alias == self._norm(exp.to_identifier(qualifier))
        ]
        replaced = (
            _join(self.bounds.get(id(r), ZERO) for r in (star.args.get("replace") or []))
            if isinstance(star, exp.Star)
            else ZERO
        )
        parts: list[_Outputs] = []
        for _, item in items:
            source = self._source_outputs(item)
            if source is None:  # a table: unknown columns, each one value read
                return DATA.join(replaced)
            parts.append(source)
        if replaced != ZERO or not parts:
            return _join([*(p.every() for p in parts), replaced, ZERO])
        names = tuple(n for p in parts for n in p.names)
        sizes = tuple(s for p in parts for s in p.sizes)
        stars = [p.star for p in parts if p.star is not None]
        return _Outputs(names, sizes, _join(stars) if stars else None)

    def _source_outputs(self, item: exp.Expr) -> _Outputs | None:
        """Outputs of a FROM item, or None for a table read from a backend."""
        if isinstance(item, exp.Table):
            cte = cte_definition(item, normalize=self._norm)
            if cte is None:
                return None
            body = self.outputs(cte.this)
            alias = cte.args.get("alias")
            if isinstance(alias, exp.TableAlias) and alias.columns:
                body = body.renamed([c.name for c in alias.columns])
            return body
        if isinstance(item, exp.Lateral):
            inner = item.this
            return self.outputs(inner) if isinstance(_query_of(inner), exp.Query) else None
        query = _query_of(item)
        if isinstance(query, (exp.Query, exp.Values)):
            out = self.outputs(query)
            alias = item.args.get("alias")
            if isinstance(alias, exp.TableAlias) and alias.columns:
                out = out.renamed([c.name for c in alias.columns])
            return out
        return None

    # ------------------------------------------------------------------ columns

    def _column(self, column: exp.Column) -> Size:
        name = column.name
        qualifier = column.args.get("table")
        if qualifier is None:
            param = self._lambda_param(column, name)
            if param is not None:
                return param
            owner = _nearest_query(column)
            if isinstance(owner, exp.SetOperation) and id(owner) in self.active:
                outputs = self.active[id(owner)]  # ORDER BY of a set operation
                named = outputs.named(name)
                return outputs.every() if named is None else named
        for select in _enclosing_selects(column):
            items = _from_items(select, self._norm)
            if isinstance(qualifier, exp.Identifier):
                wanted = self._norm(qualifier)
                matches = [item for alias, item in items if alias == wanted]
                if matches:
                    return _join(self._named(item, name) for item in matches)
                continue
            found = (self._named_exact(item, name) for _, item in items)
            hits = [h for h in found if h is not None]
            hits.extend(
                self.bounds[id(p)]
                for p in select.expressions
                if p.alias_or_name.lower() == name.lower() and id(p) in self.bounds
            )
            own = self._norm(column.this)
            hits.extend(self._row(item) for alias, item in items if alias == own)  # whole row
            if hits:
                return _join(hits)
        return self._anything(column)  # a struct field (s.f), or a name nothing defines

    def _named(self, item: exp.Expr, name: str) -> Size:
        """A column of a FROM item; every column it has when the name is not found."""
        source = self._source_outputs(item)
        if source is None:
            return DATA  # a table's column: one value read
        found = source.named(name)
        return source.every() if found is None else found

    def _named_exact(self, item: exp.Expr, name: str) -> Size | None:
        """A column of a FROM item, or None when the item has no column of that name (a
        table may have any column)."""
        source = self._source_outputs(item)
        return DATA if source is None else source.named(name)

    def _row(self, item: exp.Expr) -> Size:
        source = self._source_outputs(item)
        return DATA.times(_ROW_UNITS) if source is None else source.total()

    def _anything(self, node: exp.Expr) -> Size:
        """A name that resolves to nothing known: the largest value any FROM item in
        scope can hold, as a whole row (conservative)."""
        sizes = [DATA]
        for select in _enclosing_selects(node):
            sizes.extend(self._row(item) for _, item in _from_items(select, self._norm))
        return _join(sizes)

    def _lambda_param(self, node: exp.Expr, name: str) -> Size | None:
        current = node.parent
        while current is not None and not isinstance(current, exp.Query):
            if isinstance(current, exp.Lambda) and any(
                p.name.lower() == name.lower() for p in current.expressions
            ):
                if id(current) in self.empty:
                    return ZERO  # sizing what the body adds for an empty element
                owner = current.parent
                listed = [
                    a
                    for a in (owner.iter_expressions() if owner is not None else [])
                    if not isinstance(a, exp.Lambda)
                ]
                return _join(self.bounds.get(id(a), DATA) for a in listed) if listed else DATA
            current = current.parent
        return None

    # ------------------------------------------------------------------ nodes

    def _size_nodes(self, root: exp.Expr) -> None:
        for node in _owned(root):
            size = self._bound(node, root)
            self.bounds[id(node)] = size
            if size.chars > MAX_SIZED_ARGUMENT or size.data > MAX_DATA_UNITS:
                raise _RefusedError(node, "too large", size)

    def _of(self, node: exp.Expr | None) -> Size:
        return self.bounds.get(id(node), ZERO) if node is not None else ZERO

    def _bound(self, node: exp.Expr, root: exp.Expr) -> Size:
        if node is not root and isinstance(node, _NESTED):
            return self._nested(node)
        if isinstance(node, exp.Literal):
            return Size(max(1, len(node.this)), 0)
        if isinstance(node, (exp.Null, exp.Boolean)):
            return FIXED
        if isinstance(node, exp.Column):
            if isinstance(node.this, exp.Star):
                return ZERO
            return self._column(node)
        if isinstance(node, exp.Identifier):
            found = self._lambda_param(node, node.name)
            return found if found is not None else ZERO
        if isinstance(node, _STRING_LITERALS):
            return Size(max(1, len(str(node.this or ""))), 0)
        if isinstance(node, (exp.Select, exp.SetOperation, exp.Values)):  # the root itself
            return ZERO
        if isinstance(node, _STRUCTURAL):
            return ZERO
        if isinstance(node, _PASS_THROUGH):
            return self._of(node.this) if isinstance(node.this, exp.Expr) else ZERO
        if isinstance(node, (exp.Func, exp.DPipe)):
            return self._function(node)
        if isinstance(node, _FIXED_NODES):
            return FIXED
        return _sum(self._of(c) for c in node.iter_expressions())

    def _nested(self, node: exp.Expr) -> Size:
        """A nested query used as a value: a scalar subquery holds one of its values."""
        parent = node.parent
        if isinstance(node, (exp.CTE, exp.With)) or isinstance(
            parent, (exp.From, exp.Join, exp.Lateral, exp.SetOperation, exp.Subquery)
        ):
            return ZERO  # sized where it is read, by the names it outputs
        out = self.outputs(node)
        if isinstance(parent, exp.Array):  # ARRAY(SELECT ...): a list of every row
            return self._aggregate(parent, out.every(), ZERO)
        return out.every()

    # ------------------------------------------------------------------ functions

    def _function(self, node: exp.Expr) -> Size:
        if isinstance(node, exp.Anonymous):
            return self._anonymous(node, node.name.lower(), list(node.expressions))
        args = list(node.iter_expressions())
        if isinstance(node, _AGGREGATES):
            value = node.this
            if isinstance(node, exp.GroupConcat):
                return self._aggregate(node, self._of(value), self._of(node.args.get("separator")))
            factor = _JSON_GROWTH if isinstance(node, _JSON_AGGREGATES) else 1
            return self._aggregate(node, _sum(self._of(a) for a in args).times(factor), ZERO)
        if isinstance(node, _QUANTILES):
            fractions = [a for a in args if a is not node.this]
            count = sum(1 for a in fractions for n in a.walk() if isinstance(n, exp.Literal))
            return Size(FIXED_CHARS * max(1, count), 0)
        if isinstance(node, exp.Repeat):
            times = _literal_count(node.args.get("times"), "repeat count", node)
            return self._multiply(node, self._of(node.this), times)
        if isinstance(node, exp.Pad):
            return Size(_literal_count(node.args.get("expression"), "pad length", node), 0)
        if isinstance(node, exp.Space):
            return Size(_literal_count(node.this, "space count", node), 0)
        if isinstance(node, exp.Format):
            style = "fmt" if node.args.get("is_fmt") else "printf"
            return self._format(node, node.this, list(node.expressions), style=style)
        if isinstance(node, exp.ConcatWs):
            values = list(node.expressions)
            separator, rest = (values[0], values[1:]) if values else (None, [])
            return self._of(separator).times(max(0, len(rest) - 1)) + _sum(
                self._of(v) for v in rest
            )
        if isinstance(node, (exp.Replace, exp.RegexpReplace)):
            search, put = node.args.get("expression"), node.args.get("replacement")
            regex = isinstance(node, exp.RegexpReplace)
            return self._replace(node, node.this, search, put, regex=regex)
        if isinstance(node, exp.ArrayToString):
            return self._join_list(node, node.this, node.args.get("expression"))
        if isinstance(node, exp.Transform):
            return self._map_lambda(node, node.this, node.args.get("expression"))
        if isinstance(node, exp.Flatten):
            return self._flatten(node.this)
        if isinstance(node, exp.ArrayConcat):
            return self._list_join(args)
        if isinstance(node, (exp.Substring, exp.Left, exp.Right)):
            key = "length" if isinstance(node, exp.Substring) else "expression"
            return self._prefix(node.this, node.args.get(key))
        if isinstance(node, exp.Chr):
            return Size(4 * max(1, len(node.expressions)), 0)
        if isinstance(node, exp.Case):
            branches = [i.args.get("true") for i in node.args.get("ifs") or []]
            return _join(self._of(b) for b in [*branches, node.args.get("default")])
        if isinstance(node, exp.If):
            return self._of(node.args.get("true")).join(self._of(node.args.get("false")))
        if isinstance(node, (exp.Cast, exp.TryCast)):
            return self._cast(node)
        if isinstance(node, _FIXED_NODES):
            return FIXED
        if isinstance(node, _PICK):
            picks = [a for a in args if a is not node.args.get("offset")]
            if isinstance(node, (exp.Nvl2, exp.Elt)):
                picks = [a for a in args if a is not node.this]
            return _join(self._of(a) for a in picks)
        if isinstance(node, _PART):
            return self._of(node.this) if isinstance(node.this, exp.Expr) else ZERO
        if isinstance(node, _LIST_BUILDERS):
            return _sum(_element(self._of(a)) for a in args)
        if isinstance(node, _SUM):
            return _sum(self._of(a) for a in args)
        for classes, factor in _GROWTH:
            if isinstance(node, classes):
                return _sum(self._of(a) for a in args).times(factor)
        if isinstance(node, _TO_TEXT):
            return self._to_text(node, node.args.get("format"), [node.this])
        if any(isinstance(a, exp.Lambda) for a in args):
            return self._other_lambda(node, args)
        raise _RefusedError(node, "the size of its result is not modelled")

    def _anonymous(self, node: exp.Expr, name: str, args: list[exp.Expr]) -> Size:
        def arg(i: int) -> exp.Expr | None:
            return args[i] if i < len(args) else None

        if name in _ANON_FIXED:
            return FIXED
        if name in _ANON_CHARS:
            return Size(4 * max(1, len(args)), 0)
        if name in _ANON_PICK:
            picks = args[1:] if name in ("nvl2", "iif", "if", "elt") else args
            return _join(self._of(a) for a in picks)
        if name in _ANON_PART:
            if name in ("left", "right"):
                return self._prefix(arg(0), arg(1))
            if name in ("substr", "mid"):
                return self._prefix(arg(0), arg(2))
            return self._of(arg(0))
        if name in _ANON_SUM:
            return _sum(self._of(a) for a in args)
        if name in _ANON_LISTS:
            return _sum(_element(self._of(a)) for a in args)
        if name in _ANON_LIST_JOINS:
            return self._list_join(args)
        if name == "flatten":
            return self._flatten(arg(0))
        if name in _ANON_GROWTH:
            return _sum(self._of(a) for a in args).times(_ANON_GROWTH[name])
        if name in _ANON_TO_TEXT:
            if name == "strftime" and _string_literal(arg(0)) is not None:
                return self._to_text(node, arg(0), args[1:])  # SQLite: strftime(format, time)
            return self._to_text(node, arg(1), args[:1])
        if name in _ANON_AGGREGATES:
            value = self._of(arg(0)).times(_ANON_AGGREGATES[name])
            return self._aggregate(node, value, _sum(self._of(a) for a in args[1:]))
        if name == "concat_ws":
            rest = args[1:]
            joins = self._of(arg(0)).times(max(0, len(rest) - 1))
            return joins + _sum(self._of(v) for v in rest)
        if name in _ANON_JOIN:
            return self._join_list(node, arg(0), args[-1] if len(args) > 1 else None)
        if name == "repeat":
            times = _literal_count(arg(1), "repeat count", node)
            return self._multiply(node, self._of(arg(0)), times)
        if name in ("lpad", "rpad"):
            return Size(_literal_count(arg(1), "pad length", node), 0)
        if name == "space":
            return Size(_literal_count(arg(0), "space count", node), 0)
        if name in ("format", "printf"):
            # An untyped format is printf syntax (SQLite's printf; SQLGlot types
            # DuckDB's format and printf as ``exp.Format``).
            return self._format(node, arg(0), args[1:], style="printf")
        if name in ("replace", "regexp_replace"):
            regex = name == "regexp_replace"
            return self._replace(node, arg(0), arg(1), arg(2), regex=regex)
        if name in _ANON_LAMBDA_MAP:
            return self._map_lambda(node, arg(0), arg(1))
        if any(isinstance(a, exp.Lambda) for a in args):
            return self._other_lambda(node, args)
        raise _RefusedError(node, "the size of its result is not modelled")

    # ------------------------------------------------------------------ builders

    def _multiply(self, node: exp.Expr, value: Size, times: int) -> Size:
        return value.times(times) if times > 1 else value

    def _aggregate(self, node: exp.Expr, value: Size, separator: Size) -> Size:
        context = node.parent
        while isinstance(context, (exp.Filter, exp.IgnoreNulls, exp.RespectNulls)):
            context = context.parent
        if isinstance(context, exp.Window):
            raise _RefusedError(
                node,
                "a string or list aggregate over a window builds one aggregate per row, so"
                " the total size has no bound",
            )
        # Every row of the group contributes its value, and at least one unit (a list
        # aggregate holds one element per row): an aggregate of an aggregate (in a CTE, a
        # derived table or a recursive term) multiplies by the group size twice.
        return (_element(value) + separator).times(ROWS_PER_GROUP)

    def _format(
        self,
        node: exp.Expr,
        fmt: exp.Expr | None,
        args: list[exp.Expr],
        *,
        style: str,
    ) -> Size:
        text = _string_literal(fmt)
        if text is None:
            raise _RefusedError(node, "the format string must be a literal")
        try:
            spec = _fmt_spec(text) if style == "fmt" else _printf_spec(text)
        except _UnreadableError as error:
            raise _RefusedError(node, f"its format string cannot be read ({error})") from None
        widths = spec.widths
        if spec.dynamic:
            if not all(isinstance(a, exp.Literal) for a in args):
                raise _RefusedError(node, "a width taken from an argument must be a literal")
            widths += sum(
                int(a.this) if len(a.this) <= _MAX_LITERAL_DIGITS else MAX_SIZED_ARGUMENT + 1
                for a in args
                if not a.is_string and a.this.isdigit()
            )
        values = _sum(self._of(a) for a in args)
        if spec.quoting:
            values = values.times(_QUOTE_GROWTH)
        return Size(len(text) + widths + spec.conversions * _CONVERSION_CHARS, 0) + values

    def _replace(
        self,
        node: exp.Expr,
        value: exp.Expr | None,
        search: exp.Expr | None,
        replacement: exp.Expr | None,
        *,
        regex: bool,
    ) -> Size:
        source = self._of(value)
        found, put = _string_literal(search), _string_literal(replacement)
        if not regex and found is not None and put is not None:
            if found == "" or len(put) <= len(found):
                return source  # no match grows the text
            factor = -(-len(put) // len(found))
            return source.times(factor)
        if regex and put is not None and put == "":
            return source + ONE
        # every position may match (an empty match), each replaced by the replacement
        return _product(node, source + ONE, self._of(replacement) + ONE)

    def _join_list(
        self, node: exp.Expr, items: exp.Expr | None, separator: exp.Expr | None
    ) -> Size:
        listed = self._of(items)
        return _product(node, listed + ONE, self._of(separator) + ONE)

    def _map_lambda(self, node: exp.Expr, items: exp.Expr | None, body: exp.Expr | None) -> Size:
        """``list_transform``: each element maps to the lambda's value. That value is at
        most what the element becomes, bounded by the lambda over the whole list (or the
        list itself, when the lambda shrinks elements), plus what the lambda adds whatever
        the element holds (``own``), once per element. A list of bound ``s`` holds at
        most ``s + 1`` elements (see the module docstring)."""
        listed = self._of(items)
        if isinstance(body, exp.Lambda):
            result, own = self._of(body.this), self._own(body)
        else:  # not a lambda: every element maps to this same value
            result = own = self._of(body)
        mapped = result.join(listed)
        if own == ZERO:
            return mapped  # each element maps to what it holds: x, upper(x), x || x
        return mapped + _product(node, listed + ONE, own)

    def _own(self, lam: exp.Lambda) -> Size:
        """What ``lam``'s body holds when its parameters are empty: what it adds to every
        element whatever the element holds. The body is sized again with the parameters
        bound to ZERO into an overlay, leaving the real bounds untouched. A lambda nested
        in that body reuses the value its own sizing stored (computed with the outer
        parameters bound to their lists, an upper bound of the value here, as every rule
        grows with its inputs), so each body is sized once more per enclosing lambda."""
        key = id(lam)
        if self.empty and key in self.own:  # inside another lambda's pass
            return self.own[key]
        real = self.bounds
        overlay: dict[int, Size] = {}
        self.bounds = ChainMap(overlay, real)
        self.empty.add(key)
        try:
            for node in _owned(lam):
                overlay[id(node)] = self._bound(node, lam)
        finally:
            self.empty.discard(key)
            self.bounds = real
        own = overlay.get(id(lam.this), ZERO)
        self.own[key] = own
        return own

    def _flatten(self, items: exp.Expr | None) -> Size:
        """``flatten``: the inner lists' elements, at most the list's own bound, plus one
        unit per inner list, as each inner list of bound ``s`` holds up to ``s + 1``
        elements (so the result's bound still bounds its element count)."""
        listed = self._of(items)
        return listed + listed + ONE

    def _list_join(self, lists: list[exp.Expr]) -> Size:
        """``list_concat``: the lists, plus one unit per list joined to another (each may
        hold one element more than its bound)."""
        return _sum(self._of(a) for a in lists) + ONE.times(max(0, len(lists) - 1))

    def _other_lambda(self, node: exp.Expr, args: list[exp.Expr]) -> Size:
        listed = _join(self._of(a) for a in args if not isinstance(a, exp.Lambda))
        bodies = [self._of(a.this) for a in args if isinstance(a, exp.Lambda)]
        if all(b.within(listed) for b in bodies):
            return listed
        raise _RefusedError(
            node, "its lambda grows each value it combines, so its size has no bound"
        )

    def _prefix(self, value: exp.Expr | None, length: exp.Expr | None) -> Size:
        source = self._of(value)
        if isinstance(length, exp.Literal) and not length.is_string and length.this.isdigit():
            n = int(length.this)
            if source.data or source.chars > n:
                return Size(n, 0)
        return source

    def _to_text(self, node: exp.Expr, fmt: exp.Expr | None, values: list[exp.Expr]) -> Size:
        text = _string_literal(fmt)
        if text is not None:  # a date or number rendered with a literal format
            return Size(len(text) * _DATE_FORMAT_GROWTH + FIXED_CHARS, 0)
        return (self._of(fmt) + _sum(self._of(v) for v in values)).times(_DATE_FORMAT_GROWTH)

    def _cast(self, node: exp.Cast) -> Size:
        to = node.args.get("to")
        if isinstance(to, exp.DataType) and to.this in _NUMERIC_TYPES:
            return FIXED
        return self._of(node.this).times(_TEXT_CAST_GROWTH)


# =========================================================================== helpers


def _nearest_query(node: exp.Expr) -> exp.Expr | None:
    current = node.parent
    while current is not None and not isinstance(current, (exp.Select, exp.SetOperation)):
        current = current.parent
    return current


def _enclosing_selects(node: exp.Expr) -> Iterator[exp.Select]:
    current = node.parent
    while current is not None:
        if isinstance(current, exp.Select):
            yield current
        current = current.parent


def _from_items(
    select: exp.Select, normalize: Callable[[exp.Expr], str]
) -> list[tuple[str, exp.Expr]]:
    """``(alias, item)`` for each FROM and JOIN item of ``select``."""
    items: list[exp.Expr] = []
    from_ = select.args.get("from_")
    if isinstance(from_, exp.From):
        items.append(from_.this)
    items.extend(j.this for j in select.args.get("joins") or [] if isinstance(j, exp.Join))
    out: list[tuple[str, exp.Expr]] = []
    for item in items:
        alias = item.args.get("alias")
        if isinstance(alias, exp.TableAlias) and isinstance(alias.this, exp.Identifier):
            out.append((normalize(alias.this), item))
        elif isinstance(item, exp.Table) and isinstance(item.this, exp.Identifier):
            out.append((normalize(item.this), item))
        else:
            out.append(("", item))
    return out


def _growing_projection(term: exp.Expr, bound: _Outputs, sizer: _Sizer) -> exp.Expr:
    """The projection of a recursive term whose size keeps growing (for the message)."""
    if not isinstance(term, exp.Select):
        return term
    projections: list[exp.Expr] = list(term.expressions)
    for i, projection in enumerate(projections):
        size = sizer.bounds.get(id(projection), ZERO)
        if i >= len(bound.sizes) or not size.within(bound.sizes[i]):
            value = projection.this if isinstance(projection, exp.Alias) else projection
            return value if isinstance(value, exp.Expr) else projection
    return projections[0] if projections else term


def oversized_value(ast: exp.Expr, *, dialect: str | None = None) -> Oversized | None:
    """The first value ``ast`` may build beyond ``MAX_SIZED_ARGUMENT`` characters or
    ``MAX_DATA_UNITS`` values read, or whose size has no bound (see the module
    docstring). ``dialect`` decides how CTE names compare (as in the binder)."""
    try:
        _Sizer(dialect).run(ast)
    except _RefusedError as refused:
        name = _shown_name(refused.node)
        size = refused.size
        if size is None:
            return Oversized(refused.node, name, None, None, refused.reason)
        if size.chars > MAX_SIZED_ARGUMENT:
            return Oversized(refused.node, name, size.chars, None, "too large")
        return Oversized(refused.node, name, None, size.data, "too many values read")
    return None
