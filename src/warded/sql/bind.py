"""Bind SQL table references to catalog relations. Owner: WP-2.

Output: a ``BoundQuery`` whose AST holds scan references (``__warded_<id> AS <alias>``)
instead of physical tables (see ``warded.ir``). Binding is scope-aware: CTE names and
derived-table aliases shadow catalog names exactly as SQL scoping does, so ``WITH
campaigns AS (SELECT * FROM main.campaigns) SELECT * FROM campaigns`` binds only the
inner reference. Every CTE is then renamed to a reserved name (``warded.sql.scoping``),
so no caller-written table name is left in the bound AST.

Reference forms (docs/DESIGN.md section 5.3):

Pinned call (``source`` given; SQL in the source's native dialect)
    ``table``, ``schema.table``, ``native_catalog.schema.table`` resolve inside the source
    via ``Catalog.resolve_native``. If the first part of a multi-part name is the name of
    *another* configured source that the caller can discover, raise CROSS_SOURCE_DENIED
    (the call is pinned). If the pinned source itself is not queryable by the role
    (``source_gate`` false), unknown and known relations alike raise RELATION_DENIED
    family errors (never reveal which).

Cross-source call (no ``source``; SQL in DuckDB dialect)
    ``source.table``, ``source.schema.table``, ``source.catalog.schema.table`` pick the
    source by its first part; ``table`` and ``schema.table`` must match exactly one
    visible relation across sources. A referenced source that the caller can discover
    must have ``source_gate`` true, else CROSS_SOURCE_DENIED (the role may see the
    source but not read it with SQL).

Always
    Unknown names -> UNKNOWN_RELATION (family RELATION_DENIED) with visible candidates
    and the ``Position`` of the reference; system catalogs (``sqlite_master``,
    ``information_schema``, ``pg_catalog``, ``duckdb_*``) are never catalogued, so they
    are unknown; a quoted string used as a table (a DuckDB replacement scan such as
    ``FROM '/etc/passwd'``) is unknown; semantic relations are not SQL tables in v1.
    A source the caller cannot discover does not exist for it: its name is read as any
    other name part, so ``hidden.table`` fails exactly like ``missing.table``.
    Two FROM items of one SELECT with the same name (``customers NATURAL JOIN
    customers``) -> AMBIGUOUS_NAME: every reference to the name would be ambiguous.

Implementation notes:

- CTE shadowing is resolved lexically (``warded.sql.scoping.cte_definition``): a
  one-part table name is a CTE reference when an enclosing ``WITH`` defines that name
  before it. A CTE's own name inside its body is the CTE only in the recursive term of a
  ``WITH RECURSIVE`` body (the right operand of its top-level UNION), as DuckDB reads
  it; elsewhere it is the physical relation and binds as a governed scan. Names compare
  under the dialect's identifier normalization.
- Every CTE definition and every reference resolved to one is renamed to
  ``__wardedcte_<n>`` (the written name stays as the table alias, so ``cte.col`` still
  resolves). A backend that scopes a name differently then fails on an unknown table; it
  can never read a physical table that was not bound.
- A table reference carrying constructs that ``inline_scans`` cannot keep (a column
  alias list, PIVOT, TABLESAMPLE, a parenthesised join, time travel, index hints) is
  refused with UNSUPPORTED_SQL rather than silently changed.
- Column references written with the table's schema or catalog
  (``main.products.unit_cost``) are rewritten to the scan alias, so qualification sees
  them.
- ``RequestedObject.columns`` holds the columns the caller *wrote*, resolved to their
  scans by qualifying against every catalog column (best effort). Columns a star only
  covers are not listed: a star never names a denied column, and govern expands it over
  the visible columns. Govern re-qualifies against the governed schema, which is the
  authoritative column check.
"""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from typing import Final

from sqlglot import exp
from sqlglot.dialects.dialect import Dialect

from warded.errors import ErrorCode, Position, WardedError
from warded.interfaces import Catalog, SourceGate, Visibility
from warded.ir import BoundQuery, RequestedObject, ScanRef, make_scan_ref, scan_table_name
from warded.sql.qualify import columns_by_scan, mark_written, normalize_name, qualify_columns
from warded.sql.scoping import cte_definition, reserved_cte_name
from warded.types import (
    Address,
    NamespacePath,
    Privilege,
    QueryMode,
    Relation,
    RelationKind,
    format_part,
)

__all__ = ["bind_sql"]

_PHYSICAL: Final = frozenset({RelationKind.TABLE, RelationKind.VIEW})
_KEPT_TABLE_ARGS: Final = frozenset({"this", "db", "catalog", "alias"})


class _Binder:
    def __init__(
        self,
        *,
        dialect: str,
        catalog: Catalog,
        pinned_source: str | None,
        visible: Visibility,
        source_gate: SourceGate,
        input_sql: str,
    ) -> None:
        self.dialect = dialect
        self.reader = Dialect.get_or_raise(dialect)
        self.catalog = catalog
        self.pinned = pinned_source
        self.visible = visible
        self.gate = source_gate
        self.sql = input_sql
        self.sources = {s.name: s for s in catalog.sources()}
        self.pinned_info = catalog.source(pinned_source) if pinned_source is not None else None
        self.pinned_gate = source_gate(pinned_source) if pinned_source is not None else True

    # ------------------------------------------------------------------ helpers

    def norm(self, ident: exp.Expr) -> str:
        if isinstance(ident, exp.Identifier):
            return self.reader.normalize_identifier(ident.copy()).name
        return ident.name

    def norm_table(self, ident: exp.Expr) -> str:
        """``norm`` for a part of a table name. The copy loses its parent, so it is marked
        as a table part: BigQuery keeps the case of table names (other dialects ignore
        the mark). ``Catalog.resolve_native`` receives these normalized parts."""
        if isinstance(ident, exp.Identifier):
            part = ident.copy()
            part.meta["is_table"] = True
            return self.reader.normalize_identifier(part).name
        return ident.name

    def position(self, node: exp.Expr) -> Position | None:
        for ident in node.walk():
            meta = ident.meta if isinstance(ident, exp.Identifier) else None
            if meta and isinstance(meta.get("start"), int):
                start = int(meta["start"])
                end = meta.get("end")
                line = self.sql.count("\n", 0, start) + 1
                col = start - (self.sql.rfind("\n", 0, start) + 1) + 1
                return Position(
                    line=line,
                    col=col,
                    start=start,
                    end=(end + 1) if isinstance(end, int) else None,
                )
        return None

    def unknown(self, table: exp.Table, written: str, source: str | None) -> WardedError:
        return WardedError(
            ErrorCode.UNKNOWN_RELATION,
            f"No relation named {written!r} is visible to you"
            + (f" in source {source!r}." if source else "."),
            candidates=self.candidates(written, source),
            position=self.position(table),
            details={"name": written},
        )

    def candidates(self, written: str, source: str | None) -> list[str]:
        last = written.rsplit(".", 1)[-1].strip('"').lower()
        names: dict[str, str] = {}
        for rel in self.catalog.relations(source=source):
            if rel.kind in _PHYSICAL and self.visible(rel.address.path):
                names.setdefault(rel.address.relation.lower(), str(rel.address))
        hits = difflib.get_close_matches(last, list(names), n=5, cutoff=0.6)
        return [names[h] for h in hits]

    def source_named(self, ident: exp.Expr) -> str | None:
        """The configured source a name part refers to, if the caller can discover it
        (exact, then folded). A source the caller cannot discover is not a source for
        it, so its name gets no special treatment and fails like any unknown name."""
        name = ident.name
        if name in self.sources:
            found: str | None = name
        else:
            folded = [s for s in self.sources if s.lower() == name.lower()]
            found = folded[0] if len(folded) == 1 else None
        if found is None or not self.visible(NamespacePath((found,))):
            return None
        return found

    # ------------------------------------------------------------------ CTE scoping

    def cte_for(self, table: exp.Table) -> exp.CTE | None:
        """The CTE this table reference names, or None for a physical relation."""
        return cte_definition(table, normalize=self.norm)

    # ------------------------------------------------------------------ resolution

    def resolve(self, table: exp.Table) -> Relation:
        parts = list(table.parts)
        written = ".".join(p.sql(dialect=self.reader) for p in parts) or table.sql()
        if not parts or not all(isinstance(p, exp.Identifier) for p in parts):
            raise self.unknown(table, written, self.pinned)
        if self.pinned is not None:
            return self.resolve_pinned(table, parts, written)
        return self.resolve_cross(table, parts, written)

    def resolve_pinned(self, table: exp.Table, parts: Sequence[exp.Expr], written: str) -> Relation:
        assert self.pinned is not None
        assert self.pinned_info is not None
        if not self.pinned_gate:
            raise WardedError(
                ErrorCode.RELATION_DENIED,
                f"Your role may not query source {self.pinned!r} with SQL.",
                hint="Call explain_grants on the source, or use a semantic metric.",
                position=self.position(table),
                details={"source": self.pinned},
            )
        if len(parts) >= 2:
            first = parts[0]
            other = self.source_named(first)
            native = {c.lower() for c in self.pinned_info.native_catalogs}
            if other is not None and other != self.pinned and first.name.lower() not in native:
                raise WardedError(
                    ErrorCode.CROSS_SOURCE_DENIED,
                    f"This call is pinned to source {self.pinned!r}; {written!r} names"
                    f" source {other!r}.",
                    hint="Drop 'source' to run a cross-source query, or query that source"
                    " on its own.",
                    position=self.position(table),
                    details={"pinned_source": self.pinned, "source": other},
                )
        if len(parts) > 3:
            raise self.unknown(table, written, self.pinned)
        names = [self.norm_table(p) for p in parts]
        rel = self.catalog.resolve_native(self.pinned, names, dialect=self.dialect)
        if rel is None or rel.kind not in _PHYSICAL or not self.visible(rel.address.path):
            raise self.unknown(table, written, self.pinned)
        return rel

    def resolve_cross(self, table: exp.Table, parts: Sequence[exp.Expr], written: str) -> Relation:
        named = self.source_named(parts[0]) if len(parts) >= 2 else None
        if named is not None and not self.gate(named):
            # Refuse on the gate before resolving, so relation names inside a source the
            # role cannot read are never probed. The caller can discover the source, so
            # naming it confirms nothing new.
            raise WardedError(
                ErrorCode.CROSS_SOURCE_DENIED,
                f"Your role may not read source {named!r} with SQL.",
                hint="Query sources your role can read, or use a semantic metric.",
                position=self.position(table),
                details={"source": named},
            )
        source = named
        rest = parts[1:] if source is not None else parts
        if not rest or len(rest) > 3:
            raise self.unknown(table, written, None)
        name = ".".join(format_part(p.name) for p in rest)
        try:
            rel = self.catalog.resolve(name, visible=self.visible, kinds=_PHYSICAL, source=source)
        except WardedError as error:
            if error.code in (ErrorCode.UNKNOWN_RELATION, ErrorCode.UNKNOWN_SOURCE):
                raise self.unknown(table, written, source) from None
            raise WardedError(
                error.code,
                error.message,
                hint=error.hint,
                candidates=error.candidates,
                position=self.position(table),
                details=error.details,
            ) from None
        if not rel.address.is_semantic and rel.kind in _PHYSICAL:
            if not self.gate(rel.address.source):
                raise WardedError(
                    ErrorCode.CROSS_SOURCE_DENIED,
                    f"Your role may not read source {rel.address.source!r} with SQL.",
                    position=self.position(table),
                    details={"source": rel.address.source},
                )
            return rel
        raise self.unknown(table, written, source)

    # ------------------------------------------------------------------ binding

    def alias_for(self, table: exp.Table) -> str:
        alias = table.args.get("alias")
        if isinstance(alias, exp.TableAlias) and alias.columns:
            raise WardedError(
                ErrorCode.UNSUPPORTED_SQL,
                "Column alias lists on a table are not supported; alias the columns in"
                " the select list instead.",
                position=self.position(table),
                details={"construct": "table column aliases"},
            )
        if isinstance(alias, exp.TableAlias) and isinstance(alias.this, exp.Identifier):
            return self.norm(alias.this)
        return self.norm(table.this) if isinstance(table.this, exp.Identifier) else table.name

    def check_extras(self, table: exp.Table) -> None:
        for key, value in table.args.items():
            if key in _KEPT_TABLE_ARGS or value is None or value == [] or value is False:
                continue
            raise WardedError(
                ErrorCode.UNSUPPORTED_SQL,
                f"The table clause '{key}' on {table.name!r} is not supported.",
                hint="Move the construct into a subquery over the table, or drop it.",
                position=self.position(table),
                details={"construct": key},
            )


def _strip_qualified_columns(tree: exp.Expr, bound: dict[int, tuple[tuple[str, ...], str]]) -> None:
    """Rewrite ``schema.table.col`` references to ``alias.col`` for bound tables."""
    for column in list(tree.find_all(exp.Column)):
        if not column.args.get("db"):
            continue
        qualifier = tuple(
            p.name.lower()
            for p in (column.args.get("catalog"), column.args.get("db"), column.args.get("table"))
            if isinstance(p, exp.Identifier)
        )
        alias = _matching_alias(column, qualifier, bound)
        if alias is not None:
            column.set("catalog", None)
            column.set("db", None)
            column.set("table", exp.to_identifier(alias, quoted=True))


def _matching_alias(
    column: exp.Column,
    qualifier: tuple[str, ...],
    bound: dict[int, tuple[tuple[str, ...], str]],
) -> str | None:
    """Alias of the nearest enclosing bound table whose written name and the column's
    qualifier agree on their common trailing parts."""
    node = column.parent
    while node is not None:
        if isinstance(node, exp.Select):
            for written, alias in _tables_of(node, bound):
                n = min(len(qualifier), len(written))
                if n and written[-n:] == qualifier[-n:]:
                    return alias
        node = node.parent
    return None


def _tables_of(
    select: exp.Select, bound: dict[int, tuple[tuple[str, ...], str]]
) -> list[tuple[tuple[str, ...], str]]:
    out: list[tuple[tuple[str, ...], str]] = []
    items: list[exp.Expr] = []
    from_ = select.args.get("from_")
    if isinstance(from_, exp.From):
        items.append(from_.this)
    items.extend(j.this for j in select.args.get("joins") or [])
    for item in items:
        entry = bound.get(id(item))
        if entry is not None:
            out.append(entry)
    return out


def _from_names(select: exp.Select, binder: _Binder) -> list[tuple[str, exp.Expr]]:
    """``(name, item)`` for the FROM and JOIN items of ``select``: the alias, or the
    table's own name, under the dialect's identifier rules."""
    items: list[exp.Expr] = []
    from_ = select.args.get("from_")
    if isinstance(from_, exp.From):
        items.append(from_.this)
    items.extend(j.this for j in select.args.get("joins") or [] if isinstance(j, exp.Join))
    out: list[tuple[str, exp.Expr]] = []
    for item in items:
        alias = item.args.get("alias")
        if isinstance(alias, exp.TableAlias) and isinstance(alias.this, exp.Identifier):
            out.append((binder.norm(alias.this), item))
        elif isinstance(item, exp.Table) and isinstance(item.this, exp.Identifier):
            out.append((binder.norm(item.this), item))
    return out


def _check_from_names(tree: exp.Expr, binder: _Binder) -> None:
    """Two FROM items of one SELECT may not share a name (``customers NATURAL JOIN
    customers``): every reference to it would be ambiguous, and column qualification
    could not tell the items apart."""
    for select in tree.find_all(exp.Select):
        seen: set[str] = set()
        for name, item in _from_names(select, binder):
            if name in seen:
                raise WardedError(
                    ErrorCode.AMBIGUOUS_NAME,
                    f"The name {name!r} is used for more than one table in one FROM clause.",
                    hint="Give each table in the FROM clause its own alias.",
                    position=binder.position(item),
                    details={"name": name},
                )
            seen.add(name)


def _rename_ctes(tree: exp.Expr, refs: list[tuple[exp.Table, exp.CTE]]) -> None:
    """Give every CTE a reserved name and point the references resolved to it there.

    A reference keeps its written name as its alias, so ``cte.col`` and ``alias.col``
    still resolve; every other table clause on it is kept as written."""
    names = {id(cte): reserved_cte_name(n) for n, cte in enumerate(tree.find_all(exp.CTE), 1)}
    for table, cte in refs:
        if not table.args.get("alias"):
            table.set("alias", exp.TableAlias(this=table.this.copy()))
        table.set("this", exp.to_identifier(names[id(cte)]))
    for cte in tree.find_all(exp.CTE):
        alias = cte.args.get("alias")
        if isinstance(alias, exp.TableAlias):
            alias.set("this", exp.to_identifier(names[id(cte)]))


def _int_literal(node: object) -> int | None:
    if isinstance(node, exp.Limit):
        node = node.expression
    elif isinstance(node, exp.Fetch):
        node = node.args.get("count")
    if isinstance(node, exp.Literal) and not node.is_string and node.this.isdigit():
        return int(node.this)
    return None


def bind_sql(
    ast: exp.Expr,
    *,
    dialect: str,
    catalog: Catalog,
    pinned_source: str | None,
    visible: Visibility,
    source_gate: SourceGate,
    input_sql: str,
) -> BoundQuery:
    """Resolve every table reference, replace each with a scan reference, and record the
    requested relations (``RequestedObject`` per distinct relation, privilege QUERY).
    Sets ``has_order_by`` and ``user_limit`` from the outermost query."""
    if not isinstance(ast, exp.Query):
        raise WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            "Only queries can be bound.",
            details={"construct": type(ast).__name__},
        )
    binder = _Binder(
        dialect=dialect,
        catalog=catalog,
        pinned_source=pinned_source,
        visible=visible,
        source_gate=source_gate,
        input_sql=input_sql,
    )
    regenerated = ast.sql(dialect=dialect, comments=False)
    tree = ast.copy()
    _check_from_names(tree, binder)

    scans: dict[str, ScanRef] = {}
    relations: dict[Address, Relation] = {}
    replacements: list[tuple[exp.Table, exp.Table]] = []
    written_parts: dict[int, tuple[tuple[str, ...], str]] = {}
    cte_refs: list[tuple[exp.Table, exp.CTE]] = []
    for table in list(tree.find_all(exp.Table, bfs=False)):
        cte = binder.cte_for(table)
        if cte is not None:
            cte_refs.append((table, cte))
            continue
        rel = binder.resolve(table)
        binder.check_extras(table)
        alias = binder.alias_for(table)
        scan_id = f"s{len(scans) + 1}"
        written = ".".join(p.sql(dialect=dialect) for p in table.parts)
        scans[scan_id] = ScanRef(scan_id, rel.address, alias, written)
        relations.setdefault(rel.address, rel)
        ref = make_scan_ref(scan_id, alias)
        replacements.append((table, ref))
        if not table.args.get("alias"):
            written_parts[id(ref)] = (tuple(p.name.lower() for p in table.parts), alias)
    for table, ref in replacements:
        table.replace(ref)
    _strip_qualified_columns(tree, written_parts)
    _rename_ctes(tree, cte_refs)

    assert isinstance(tree, exp.Query)
    requested = _requested(tree, scans, relations, dialect)
    outer_selects = tree.selects
    has_star = any(isinstance(e, exp.Star) or isinstance(e.this, exp.Star) for e in outer_selects)
    return BoundQuery(
        mode=QueryMode.SQL,
        ast=tree,
        dialect=dialect,
        scans=scans,
        requested=requested,
        pinned_source=pinned_source,
        output_names=() if has_star else tuple(tree.named_selects),
        has_order_by=bool(tree.args.get("order")),
        user_limit=_int_literal(tree.args.get("limit")),
        input_sql=regenerated,
    )


def _requested(
    tree: exp.Query,
    scans: dict[str, ScanRef],
    relations: dict[Address, Relation],
    dialect: str,
) -> tuple[RequestedObject, ...]:
    """One RequestedObject per distinct relation, with the columns the caller wrote on
    it when they can be resolved against the full catalog columns (best effort). Star
    expansions are not counted: ``SELECT *`` names no column."""
    read: dict[str, frozenset[str]] = {}
    schema = {
        scan_table_name(sid): [(c.name, c.data_type) for c in relations[s.address].columns]
        for sid, s in scans.items()
    }
    if scans:
        try:
            qualified = qualify_columns(
                mark_written(tree.copy()), schema=schema, denied={}, dialect=dialect
            )
            read = columns_by_scan(qualified, written_only=True)
        except WardedError:
            read = {}
    columns: dict[Address, set[str]] = {a: set() for a in relations}
    for sid, scan in scans.items():
        rel = relations[scan.address]
        by_norm = {normalize_name(c.name, dialect): c.name for c in rel.columns}
        for name in read.get(sid, frozenset()):
            columns[scan.address].add(by_norm.get(name, name))
    return tuple(
        RequestedObject(
            address=address,
            kind=rel.kind,
            privilege=Privilege.QUERY,
            columns=frozenset(columns[address]),
        )
        for address, rel in relations.items()
    )
