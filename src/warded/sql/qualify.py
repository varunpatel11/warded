"""Column qualification against a governed schema. Owner: WP-2 (used by WP-4's govern).

``schema`` maps each scan table name (``__warded_s1``) to the columns the role may read,
in order. Qualification expands ``*``, ``t.*``, ``* EXCLUDE (...)``, ``NATURAL JOIN`` and
``USING`` over exactly those columns, so denied columns can never appear through star
expansion, and any explicit reference to a column outside the schema fails.

SQLGlot's own validation is not enough on its own (it leaves an unknown column inside
``HAVING max(x)`` unqualified, does not check ``cte.col`` against the CTE's outputs, and
treats a NATURAL JOIN whose only shared name is a denied column as a cross join), so
qualification runs three passes:

1. **Pre-check** on the normalized tree: a reference to a denied column of a scan in
   scope (qualified or not), a USING column that is denied, or a NATURAL JOIN whose
   sides share a name that is denied on one side -> COLUMN_DENIED.
2. **Qualify** with ``sqlglot.optimizer.qualify`` (stars expanded over the governed
   schema only).
3. **Validate** every column of the result: unqualified columns must be select-alias
   references outside the projection (an unqualified name that two FROM items expose is
   AMBIGUOUS_COLUMN, with ``alias.column`` candidates built from visible columns only);
   qualified columns must exist on their source (governed scan, CTE or derived table).

Identifiers follow the dialect's normalization (``"EMAIL"`` is ``email`` in SQLite and
DuckDB; quoted case is kept in Postgres).
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable, Mapping, Sequence

from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.errors import OptimizeError, SchemaError
from sqlglot.optimizer.normalize_identifiers import normalize_identifiers
from sqlglot.optimizer.qualify import qualify
from sqlglot.optimizer.scope import Scope, traverse_scope
from sqlglot.schema import MappingSchema

from warded.errors import ErrorCode, Position, WardedError
from warded.ir import SCAN_TABLE_PREFIX
from warded.types import DataType

__all__ = [
    "WRITTEN_META",
    "GovernedSchema",
    "analysis_error",
    "columns_by_scan",
    "mapping_schema",
    "mark_written",
    "normalize_name",
    "qualify_columns",
    "sqlglot_type",
]

GovernedSchema = Mapping[str, Sequence[tuple[str, DataType]]]
"""Scan table name -> ordered (column name, type) pairs the role may read."""

WRITTEN_META = "warded_written"
"""Node metadata key marking a column the caller wrote (see ``mark_written``)."""

_SQLGLOT_TYPES: Mapping[DataType, str] = {
    DataType.STRING: "TEXT",
    DataType.INTEGER: "BIGINT",
    DataType.DECIMAL: "DECIMAL",
    DataType.FLOAT: "DOUBLE",
    DataType.BOOLEAN: "BOOLEAN",
    DataType.DATE: "DATE",
    DataType.TIME: "TIME",
    DataType.DATETIME: "TIMESTAMP",
    DataType.DATETIME_TZ: "TIMESTAMPTZ",
    DataType.OPAQUE: "UNKNOWN",
}

_ERROR_NAME = re.compile(
    r"Unknown column: (?P<a>\S+)|Cannot automatically join: (?P<b>\S+)"
    r"|Column '(?P<c>[^']+)' could not be resolved|Ambiguous column '(?P<d>[^']+)'"
)


def sqlglot_type(data_type: DataType) -> str:
    """SQLGlot type name for a logical type (used for schemas and type annotation)."""
    return _SQLGLOT_TYPES[DataType(data_type)]


def normalize_name(name: str, dialect: str | Dialect) -> str:
    """A stored (exact) identifier as the dialect compares it: case-insensitive dialects
    fold it, case-sensitive ones keep it."""
    reader = Dialect.get_or_raise(dialect)
    return reader.normalize_identifier(exp.to_identifier(name, quoted=True)).name


def mapping_schema(schema: GovernedSchema, dialect: str) -> MappingSchema:
    """SQLGlot schema over normalized scan and column names."""
    reader = Dialect.get_or_raise(dialect)
    mapping: dict[str, object] = {}
    for table, columns in schema.items():
        mapping[normalize_name(table, reader)] = {
            normalize_name(col, reader): sqlglot_type(dt) for col, dt in columns
        }
    return MappingSchema(mapping, dialect=dialect, normalize=False)


def _is_scan(node: object) -> bool:
    return (
        isinstance(node, exp.Table)
        and node.name.startswith(SCAN_TABLE_PREFIX)
        and not node.args.get("db")
        and not node.args.get("catalog")
    )


def _position(node: exp.Expr, input_sql: str | None = None) -> Position | None:
    ident = node.this if isinstance(node, exp.Column) else node
    meta = ident.meta if isinstance(ident, exp.Expr) else {}
    start = meta.get("start")
    end = meta.get("end")
    line = meta.get("line")
    col = meta.get("col")
    if not isinstance(start, int):
        return None
    end_excl = end + 1 if isinstance(end, int) else None
    if isinstance(line, int) and isinstance(col, int) and isinstance(end, int):
        # SQLGlot's col is the column of the identifier's last character.
        start_col = max(1, col - (end - start))
        return Position(line=max(1, line), col=start_col, start=start, end=end_excl)
    return Position(line=1, col=start + 1, start=start, end=end_excl)


class _Context:
    """Normalized schema facts shared by the passes."""

    def __init__(self, schema: GovernedSchema, denied: Mapping[str, frozenset[str]], d: Dialect):
        self.dialect = d
        self.visible: dict[str, list[str]] = {
            normalize_name(t, d): [normalize_name(c, d) for c, _ in cols]
            for t, cols in schema.items()
        }
        self.denied: dict[str, frozenset[str]] = {
            normalize_name(t, d): frozenset(normalize_name(c, d) for c in cols)
            for t, cols in denied.items()
        }
        self.all_denied = frozenset().union(*self.denied.values()) if self.denied else frozenset()
        self.all_visible = sorted({c for cols in self.visible.values() for c in cols})

    def denied_on(self, table: str) -> frozenset[str]:
        return self.denied.get(table, frozenset()) - frozenset(self.visible.get(table, ()))

    def error(self, name: str, node: exp.Expr | None) -> WardedError:
        position = _position(node) if node is not None else None
        if name in self.all_denied:
            return WardedError(
                ErrorCode.COLUMN_DENIED,
                f"Column '{name}' is not granted to your role.",
                position=position,
                details={"column": name},
            )
        candidates = difflib.get_close_matches(name, self.all_visible, n=5, cutoff=0.6)
        return WardedError(
            ErrorCode.UNKNOWN_COLUMN,
            f"Column '{name}' could not be resolved.",
            candidates=candidates,
            position=position,
            details={"column": name},
        )


# =========================================================================== public API


def qualify_columns(
    ast: exp.Expr,
    *,
    schema: GovernedSchema,
    denied: Mapping[str, frozenset[str]],
    dialect: str,
) -> exp.Expr:
    """Return a qualified copy of ``ast`` (``sqlglot.optimizer.qualify`` with
    ``validate_qualify_columns``). An unresolved column raises COLUMN_DENIED when it is in
    ``denied`` for a scan in scope (discoverable but not readable), otherwise
    UNKNOWN_COLUMN with candidates from the schema and the reference's ``Position``.

    Any other failure of SQLGlot's scope analysis is a property of the caller's SQL, not
    an internal fault: a name used for two FROM items raises AMBIGUOUS_NAME, anything else
    UNSUPPORTED_SQL. SQLGlot's own message is never returned."""
    reader = Dialect.get_or_raise(dialect)
    ctx = _Context(schema, denied, reader)
    tree = normalize_identifiers(ast.copy(), dialect=reader)

    try:
        _precheck(tree, ctx)
        try:
            qualified = qualify(
                tree,
                dialect=reader,
                schema=mapping_schema(schema, dialect),
                expand_stars=True,
                validate_qualify_columns=False,
                quote_identifiers=True,
                identify=False,
            )
        except (OptimizeError, SchemaError) as error:
            match = _ERROR_NAME.search(str(error))
            if match is None:
                raise
            name = next(g for g in match.groups() if g)
            raise ctx.error(name, _find_column(tree, name)) from None
        _validate(qualified, ctx)
    except (OptimizeError, SchemaError) as error:
        raise analysis_error(error) from None
    return qualified


_ALIAS_USED = re.compile(r"Alias already used: (?P<name>\S+)")


def analysis_error(error: Exception) -> WardedError:
    """The stable error for a failure of SQLGlot's scope analysis on caller SQL."""
    found = _ALIAS_USED.search(str(error))
    if found is not None:
        name = found.group("name")
        return WardedError(
            ErrorCode.AMBIGUOUS_NAME,
            f"The name {name!r} is used for more than one table in one FROM clause.",
            hint="Give each table in the FROM clause its own alias.",
            details={"name": name},
        )
    return WardedError(
        ErrorCode.UNSUPPORTED_SQL,
        "The query's names could not be resolved unambiguously.",
        hint="Alias every table and qualify columns with those aliases.",
        details={"construct": "name resolution"},
    )


def mark_written(tree: exp.Expr) -> exp.Expr:
    """Tag every column node of ``tree`` as written by the caller (in place).

    Qualification keeps node metadata, while the columns a star expands to are new
    nodes, so ``columns_by_scan(..., written_only=True)`` can tell a column the caller
    named from one a ``*`` merely covers."""
    for column in tree.find_all(exp.Column):
        column.meta[WRITTEN_META] = True
    return tree


def columns_by_scan(
    qualified: exp.Expr, *, written_only: bool = False
) -> dict[str, frozenset[str]]:
    """Scan id -> columns the qualified query reads from that scan (any clause).

    With ``written_only``, only columns tagged by ``mark_written`` before qualification
    count: star expansions are left out."""
    out: dict[str, set[str]] = {}
    for scope in traverse_scope(qualified):
        for column in _columns(scope):
            if not column.table:
                continue
            if written_only and not column.meta.get(WRITTEN_META):
                continue
            source = _source_for(scope, column.table)
            if _is_scan(source):
                assert isinstance(source, exp.Table)
                scan_id = source.name[len(SCAN_TABLE_PREFIX) :]
                out.setdefault(scan_id, set()).add(column.name)
    return {k: frozenset(v) for k, v in out.items()}


# =========================================================================== passes


_NESTED: tuple[type[exp.Expr], ...] = (exp.Query, exp.Subquery, exp.CTE, exp.With)


def _columns(scope: Scope) -> list[exp.Column]:
    """Every column node that belongs to ``scope`` itself, in any clause.

    ``Scope.columns`` is not used: it omits columns inside aggregates in HAVING (for
    example ``HAVING max(unit_cost) > 50``), which would hide a denied column."""
    root = scope.expression

    def nested(node: exp.Expr) -> bool:
        return node is not root and isinstance(node, _NESTED)

    return [
        node
        for node in root.walk(prune=nested)
        if isinstance(node, exp.Column) and not isinstance(node.this, exp.Star)
    ]


def _source_for(scope: Scope, name: str) -> object | None:
    current: Scope | None = scope
    while current is not None:
        if name in current.sources:
            return current.sources[name]
        current = current.parent
    return None


def _in_projection(column: exp.Expr, select: exp.Expr) -> bool:
    node: exp.Expr | None = column
    while node is not None and node.parent is not None:
        if node.parent is select:
            return node.arg_key == "expressions"
        node = node.parent
    return False


def _alias_names(select: exp.Expr) -> set[str]:
    return (
        {e.alias for e in select.expressions if isinstance(e, exp.Alias)}
        if isinstance(select, exp.Select)
        else set()
    )


def _source_names(source: object, ctx: _Context) -> frozenset[str] | None:
    """All column names a FROM item exposes (visible and denied), None if unknown."""
    if _is_scan(source):
        assert isinstance(source, exp.Table)
        return frozenset(ctx.visible.get(source.name, ())) | ctx.denied_on(source.name)
    if isinstance(source, Scope):
        names = (
            list(source.expression.named_selects)
            if isinstance(source.expression, exp.Query)
            else []
        )
        if "*" in names or not names:
            return None
        return frozenset(names)
    return None


def _from_items(select: exp.Select) -> list[exp.Expr]:
    items: list[exp.Expr] = []
    from_ = select.args.get("from_")
    if isinstance(from_, exp.From):
        items.append(from_.this)
    for join in select.args.get("joins") or []:
        items.append(join.this)
    return items


def _item_alias(item: exp.Expr) -> str:
    return item.alias_or_name


def _precheck(tree: exp.Expr, ctx: _Context) -> None:
    for scope in traverse_scope(tree):
        select = scope.expression
        scans = {
            alias: src
            for alias, src in scope.sources.items()
            if _is_scan(src) and isinstance(src, exp.Table)
        }
        aliases = _alias_names(select)
        for column in _columns(scope):
            name = column.name
            if column.table:
                source = _source_for(scope, column.table)
                if _is_scan(source):
                    assert isinstance(source, exp.Table)
                    if name in ctx.denied_on(source.name):
                        raise ctx.error(name, column)
                continue
            if name in aliases and not _in_projection(column, select):
                continue  # ORDER BY / GROUP BY / HAVING reference to a select alias
            if any(name in ctx.denied_on(t.name) for t in scans.values()):
                raise ctx.error(name, column)
        if isinstance(select, exp.Select):
            _precheck_joins(select, scope, ctx)


def _precheck_joins(select: exp.Select, scope: Scope, ctx: _Context) -> None:
    items = _from_items(select)
    joins = select.args.get("joins") or []
    for index, join in enumerate(joins, start=1):
        left_items, right_item = items[:index], items[index]

        def denied_of(nodes: Iterable[exp.Expr]) -> frozenset[str]:
            out: frozenset[str] = frozenset()
            for node in nodes:
                src = scope.sources.get(_item_alias(node))
                if _is_scan(src):
                    assert isinstance(src, exp.Table)
                    out |= ctx.denied_on(src.name)
            return out

        left_denied = denied_of(left_items)
        right_denied = denied_of([right_item])
        for ident in join.args.get("using") or []:
            name = ident.name
            if name in left_denied or name in right_denied:
                raise ctx.error(name, ident)
        if str(join.args.get("method") or "").upper() == "NATURAL":
            right_names = _source_names(scope.sources.get(_item_alias(right_item)), ctx)
            left_names: frozenset[str] = frozenset()
            for node in left_items:
                names = _source_names(scope.sources.get(_item_alias(node)), ctx)
                left_names |= names or frozenset()
            clash = (left_denied & (right_names or frozenset())) | (right_denied & left_names)
            if clash:
                raise ctx.error(sorted(clash)[0], None)


def _owners(scope: Scope, name: str, ctx: _Context) -> list[str]:
    """Aliases of the FROM items of ``scope`` that expose ``name`` to the role. Only
    visible columns count, so an ambiguity never reveals a denied or hidden column."""
    owners: list[str] = []
    for alias, (_, source) in scope.selected_sources.items():
        if _is_scan(source):
            assert isinstance(source, exp.Table)
            names: frozenset[str] = frozenset(ctx.visible.get(source.name, ()))
        else:
            names = _source_names(source, ctx) or frozenset()
        if name in names:
            owners.append(alias)
    return sorted(owners)


def _ambiguous(name: str, owners: Sequence[str], node: exp.Expr) -> WardedError:
    return WardedError(
        ErrorCode.AMBIGUOUS_COLUMN,
        f"Column '{name}' is ambiguous: {', '.join(owners)} all have it.",
        candidates=[f"{owner}.{name}" for owner in owners],
        position=_position(node),
        details={"column": name},
    )


def _validate(qualified: exp.Expr, ctx: _Context) -> None:
    for scope in traverse_scope(qualified):
        select = scope.expression
        aliases = set(select.named_selects) if isinstance(select, exp.Query) else set()
        for column in _columns(scope):
            name = column.name
            if column.args.get("db") or column.args.get("catalog"):
                raise ctx.error(name, column)
            if not column.table:
                if name in aliases and not _in_projection(column, select):
                    continue
                owners = _owners(scope, name, ctx)
                if len(owners) > 1:
                    raise _ambiguous(name, owners, column)
                raise ctx.error(name, column)
            source = _source_for(scope, column.table)
            if source is None:
                raise ctx.error(name, column)
            names = _source_names(source, ctx)
            if _is_scan(source):
                assert isinstance(source, exp.Table)
                if name not in ctx.visible.get(source.name, ()):
                    raise ctx.error(name, column)
            elif names is not None and name not in names and not _alias_columns(source, name):
                raise ctx.error(name, column)


def _alias_columns(source: object, name: str) -> bool:
    """True when a derived table or CTE declares ``name`` in its column list."""
    if not isinstance(source, Scope):
        return False
    node = source.expression.parent
    alias = node.args.get("alias") if isinstance(node, (exp.Subquery, exp.CTE)) else None
    if isinstance(alias, exp.TableAlias):
        return any(c.name == name for c in alias.columns)
    return False


def _find_column(tree: exp.Expr, name: str) -> exp.Expr | None:
    for column in tree.find_all(exp.Column):
        if column.name == name:
            return column
    for ident in tree.find_all(exp.Identifier):
        if ident.name == name:
            return ident
    return None
