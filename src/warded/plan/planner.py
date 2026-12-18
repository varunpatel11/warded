"""``PlannerImpl``. Owner: WP-5.

Steps (docs/DESIGN.md section 9.2):

0. ``warded.ir.verify_seal(governed)``: fail closed on any change since govern; then
   check that every table is a scan reference with a governed scan or a CTE in scope
   (reserved CTE names in SQL mode), so no unbound name can reach a backend.
1. **Single source.** If every scan reads one source and the dialect profile supports
   every construct used (e.g. FULL OUTER JOIN), inline the governed scans
   (``warded.ir.inline_scans``), paginate the outermost query, render in the source's
   dialect: one ``final`` fragment, no remainder. SQL written in another dialect
   (unpinned SQL is DuckDB) runs whole on the source only if every function and every
   construct exists there (``_foreign_function``, ``_foreign_construct``: LATERAL,
   whole-row references, POSITIONAL and ASOF joins, BY NAME set operations and more);
   otherwise it runs in the federation engine, or is refused where federation is off.
2. **Cross-source.** Federation must be enabled and every scanned source must allow it
   (else CROSS_SOURCE_DENIED). Then, in order:
   a. every non-recursive CTE whose scans all come from one source (transitively through
      the CTEs it reads) becomes one fragment, so semantic legs and per-source
      aggregations are pushed down whole;
   b. each remaining scan becomes a fragment ``SELECT <needed columns> FROM (<governed
      scan>) AS a WHERE <conjuncts of the outer WHERE that reference only this scan>``
      (filter and column pushdown; predicates apply to governed output, so they cannot
      widen access);
   c. the remainder is the query with those parts replaced by fragment tables
      (``f1``, ``f2``, ...), paginated, rendered as DuckDB SQL.
   Every cross-source fragment carries ``row_cap = limits.fragment_max_rows``.
3. Warnings: unordered pagination, fragments without pushed filters.

Aggregate pushdown below joins and fusing same-connection fragments are future work.

Invariants kept here (never relaxed):

- The governed query and its scans are never mutated; the planner works on copies, and
  every governed select reaches a backend only through ``inline_scans`` (verbatim). The
  one addition is an access-path hint: on SQLite, scans that mask, deny or hide columns
  read their table ``NOT INDEXED`` (``DialectProfile.unindexed_restricted_scans``), so a
  covering index on a protected column cannot order the rows by raw values. The hint
  changes no projection, predicate or result set.
- A conjunct is pushed into a scan fragment only when it reads that scan alone, is
  built from plain comparisons, boolean logic, arithmetic, literals and columns (no
  functions, subqueries or casts), and the scan is not on the null-supplying side of an
  outer join. Pushed conjuncts stay in the remainder too, so pushdown only ever
  reduces fetched rows; it never changes the answer.
- Column pruning falls back to every governed column whenever a reference cannot be
  attributed with certainty (stars, unqualified columns, scope analysis failure).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Final

from sqlglot import exp
from sqlglot.optimizer.scope import Scope, traverse_scope

from warded.config.models import FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Catalog
from warded.ir import (
    SCAN_TABLE_PREFIX,
    Fragment,
    GovernedQuery,
    GovernedScan,
    PageSpec,
    Plan,
    inline_scans,
    iter_scan_refs,
    make_scan_ref,
    verify_seal,
)
from warded.plan.paging import page_take
from warded.sql.dialects import profile
from warded.sql.render import paginate, render
from warded.sql.scoping import is_reserved_cte, unbound_tables
from warded.types import QueryMode

__all__ = ["HUB_DIALECT", "PlannerImpl"]

HUB_DIALECT: Final = "duckdb"
"""Dialect of the remainder: it runs in the federation engine."""

_PUSHABLE_NODES: Final = (
    exp.Column,
    exp.Identifier,
    exp.Literal,
    exp.Boolean,
    exp.Null,
    exp.EQ,
    exp.NEQ,
    exp.GT,
    exp.GTE,
    exp.LT,
    exp.LTE,
    exp.In,
    exp.Between,
    exp.Like,
    exp.ILike,
    exp.Is,
    exp.Not,
    exp.And,
    exp.Or,
    exp.Paren,
    exp.Neg,
    exp.Add,
    exp.Sub,
    exp.Mul,
    exp.Div,
)

_UNSAFE_JOIN_SIDES: Final = frozenset({"RIGHT", "FULL"})
_PLAIN_JOIN_KINDS: Final = frozenset({"", "INNER", "CROSS"})
_ORDERED_JOIN_METHODS: Final = frozenset({"ASOF", "POSITIONAL"})
"""Joins whose matches depend on the other rows of a side: no filter may be pushed."""

_GROUP_BY_ALL: Final = frozenset({"duckdb", "snowflake", "databricks"})
_NO_LATERAL: Final = frozenset({"sqlite"})
_NO_GROUPING_SETS: Final = frozenset({"sqlite", "mysql"})
_NO_QUANTIFIED: Final = frozenset({"sqlite"})
_NO_NESTED: Final = frozenset({"sqlite", "mysql"})


def _construct(node: exp.Expr, dialect: str) -> str | None:
    """The name of a construct of canonical (DuckDB) SQL that the ``dialect`` backend
    cannot run as rendered, or None. SQLGlot passes these through unchanged, so the
    backend would reject the statement (security review 2, N2). Constructs SQLGlot knows
    it cannot render are caught when the plan is rendered instead."""
    found: str | None = None
    if isinstance(node, exp.TableColumn):
        found = "whole-row reference"
    elif isinstance(node, exp.PositionalColumn):
        found = "positional column reference"
    elif isinstance(node, exp.Lambda):
        found = "lambda"
    elif isinstance(node, exp.Join):
        method = str(node.args.get("method") or "").upper()
        found = f"{method} JOIN" if method in _ORDERED_JOIN_METHODS else None
    elif isinstance(node, exp.SetOperation) and node.args.get("by_name"):
        found = "set operation BY NAME"
    elif isinstance(node, exp.Group) and node.args.get("all") and dialect not in _GROUP_BY_ALL:
        found = "GROUP BY ALL"
    elif (
        isinstance(node, exp.Ordered)
        and isinstance(node.this, (exp.Var, exp.Column))
        and node.this.name.upper() == "ALL"
        and dialect not in _GROUP_BY_ALL
    ):
        found = "ORDER BY ALL"
    elif isinstance(node, exp.Lateral) and dialect in _NO_LATERAL:
        found = "LATERAL"
    elif isinstance(node, (exp.Rollup, exp.Cube, exp.GroupingSets)):
        found = "ROLLUP, CUBE or GROUPING SETS" if dialect in _NO_GROUPING_SETS else None
    elif isinstance(node, (exp.Any, exp.All)) and dialect in _NO_QUANTIFIED:
        found = "ANY or ALL over a subquery"
    elif isinstance(node, (exp.Bracket, exp.Dot)) and dialect in _NO_NESTED:
        found = "list or struct access"
    elif isinstance(node, exp.DataType) and node.args.get("nested") and dialect in _NO_NESTED:
        found = "list, struct or map type"
    return found


class _FragmentNames:
    """Hands out ``f1``, ``f2``, ... skipping every identifier the query already uses, so
    a fragment table can never be shadowed by a caller's CTE or alias."""

    def __init__(self, tree: exp.Expr) -> None:
        self._used = {i.name.lower() for i in tree.find_all(exp.Identifier)}
        self._n = 0

    def next(self) -> str:
        while True:
            self._n += 1
            name = f"f{self._n}"
            if name not in self._used:
                self._used.add(name)
                return name


def _no_scan_refs(ast: exp.Expr) -> None:
    for scan_id, _ in iter_scan_refs(ast):
        raise WardedError(ErrorCode.INTERNAL_ERROR, f"scan {scan_id} was not planned")


def _table_names(ast: exp.Expr) -> set[str]:
    return {
        t.name.lower()
        for t in ast.find_all(exp.Table)
        if not t.args.get("db") and not t.args.get("catalog")
    }


def _has_full_join(ast: exp.Expr) -> bool:
    return any((j.side or "").upper() == "FULL" for j in ast.find_all(exp.Join))


_CALL: Final = re.compile(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_WORD_OPERATOR: Final = re.compile(r"l\s+([A-Za-z_]+)\s+r")
_FUNCTION_OPERATORS: Final = frozenset({"regexp", "match"})
"""Operators a backend implements by calling a function (SQLite's ``x REGEXP y`` calls
``regexp(y, x)``, which only exists when the application registers it)."""


def _rendered_function(node: exp.Expr, dialect: str) -> str | None:
    """The lower-cased name of the function a node renders to in ``dialect``: a call's
    name, or a function-backed operator (``REGEXP``). None for other operators and
    keyword forms (``AND``, ``CASE``, ``x -> y``)."""
    if isinstance(node, exp.Anonymous):
        return node.name.lower()
    if isinstance(node, exp.Binary):  # render the operator alone, not its operands
        shell = node.copy()
        shell.set("this", exp.column("l"))
        shell.set("expression", exp.column("r"))
        text = shell.sql(dialect=dialect)
        word = _WORD_OPERATOR.fullmatch(text)
        if word is not None:
            name = word.group(1).lower()
            return name if name in _FUNCTION_OPERATORS else None
    else:
        text = node.sql(dialect=dialect)
    match = _CALL.match(text)
    return match.group(1).lower() if match else None


def _assert_bound(governed: GovernedQuery) -> None:
    """Defence in depth behind govern: every table of the governed AST is a scan
    reference with a governed scan, or a CTE source in its own scope (and in SQL mode a
    CTE carries the binder's reserved name). Any other table would reach a backend
    ungoverned, so the plan fails closed."""

    def is_scan(table: exp.Table) -> bool:
        name = table.name
        return (
            name.startswith(SCAN_TABLE_PREFIX)
            and not table.args.get("db")
            and not table.args.get("catalog")
            and name[len(SCAN_TABLE_PREFIX) :] in governed.scans
        )

    if unbound_tables(governed.ast, is_scan=is_scan):
        raise WardedError(ErrorCode.INTERNAL_ERROR, "the governed query reads an unbound table")
    if governed.bound.mode is QueryMode.SQL and any(
        not is_scan(t) and not is_reserved_cte(t.name) for t in governed.ast.find_all(exp.Table)
    ):
        raise WardedError(ErrorCode.INTERNAL_ERROR, "the governed query keeps a written table name")


def _is_ordered(governed: GovernedQuery) -> bool:
    return governed.bound.has_order_by or governed.ast.args.get("order") is not None


def _restricted(scan: GovernedScan) -> bool:
    """True when the role cannot see some raw column of the scan (mask, deny, hide)."""
    policy = scan.policy
    return bool(policy.masks or policy.denied_columns or policy.hidden_column_count)


def _unindexed(scan: GovernedScan) -> GovernedScan:
    """A copy of ``scan`` whose table is read ``NOT INDEXED`` (SQLite access-path hint)."""
    select = scan.select.copy()
    from_ = select.args.get("from_")
    table = from_.this if isinstance(from_, exp.From) else None
    if not isinstance(table, exp.Table):
        raise WardedError(ErrorCode.INTERNAL_ERROR, f"governed scan {scan.scan_id} reads no table")
    table.set("indexed", False)
    return replace(scan, select=select)


def _resolve_source(scope: Scope, name: str) -> object:
    current: Scope | None = scope
    while current is not None:
        if name in current.sources:
            return current.sources[name]
        current = current.parent
    return None


def _conjuncts(condition: exp.Expr) -> list[exp.Expr]:
    if isinstance(condition, exp.And):
        return list(condition.flatten())
    if isinstance(condition, exp.Paren) and isinstance(condition.this, exp.And):
        return list(condition.this.flatten())
    return [condition]


def _pushable(conjunct: exp.Expr, alias: str) -> bool:
    columns = list(conjunct.find_all(exp.Column))
    if not columns:
        return False
    if any(not isinstance(node, _PUSHABLE_NODES) for node in conjunct.walk()):
        return False
    return all(c.table == alias and not isinstance(c.this, exp.Star) for c in columns)


class _ColumnUse:
    """Which governed columns each scan reference needs, from scope analysis."""

    def __init__(self, tree: exp.Expr) -> None:
        self.needed: dict[int, set[str]] = {}
        self.need_all: set[int] = set()
        self.scope_of: dict[int, Scope] = {}
        try:
            scopes = list(traverse_scope(tree))
        except Exception:  # analysis is an optimisation only: fall back to no pruning
            self.ok = False
            return
        self.ok = True
        for scope in scopes:
            self.scope_of[id(scope.expression)] = scope
            self._collect(scope)

    def _tables_in(self, scope: Scope) -> Iterable[exp.Table]:
        return (s for s in scope.sources.values() if isinstance(s, exp.Table))

    def _collect(self, scope: Scope) -> None:
        for column in scope.columns:
            name = column.table
            if not name:
                self.need_all.update(id(t) for t in self._tables_in(scope))
                continue
            source = _resolve_source(scope, name)
            if not isinstance(source, exp.Table):
                continue
            if isinstance(column.this, exp.Star):
                self.need_all.add(id(source))
            else:
                self.needed.setdefault(id(source), set()).add(column.name)
        for whole in scope.expression.find_all(exp.TableColumn):  # SELECT c FROM t AS c
            source = _resolve_source(scope, whole.name)
            if isinstance(source, exp.Table):
                self.need_all.add(id(source))
        for star in scope.expression.find_all(exp.Star):
            parent = star.parent
            if isinstance(parent, exp.Column):
                source = _resolve_source(scope, parent.table) if parent.table else None
                if isinstance(source, exp.Table):
                    self.need_all.add(id(source))
                else:
                    self.need_all.update(id(t) for t in self._tables_in(scope))
            elif isinstance(parent, exp.Select):
                self.need_all.update(id(t) for t in self._tables_in(scope))

    def columns_for(self, table: exp.Table, governed_columns: list[str]) -> list[str]:
        if not self.ok or id(table) in self.need_all:
            return governed_columns
        wanted = self.needed.get(id(table), set())
        if wanted - set(governed_columns):
            return governed_columns  # cannot attribute with certainty: fetch everything
        chosen = [c for c in governed_columns if c in wanted]
        return chosen or governed_columns[:1]  # keep the row count when no column is read


class PlannerImpl:
    """Implements ``warded.interfaces.Planner``."""

    def __init__(
        self,
        catalog: Catalog,
        *,
        limits: LimitsConfig,
        federation: FederationConfig,
        source_dialects: dict[str, str],
        source_federation: dict[str, bool],
    ) -> None:
        self._catalog = catalog
        self._limits = limits
        self._federation = federation
        self._source_dialects = dict(source_dialects)
        self._source_federation = dict(source_federation)

    # ------------------------------------------------------------------ config lookups

    def _dialect(self, source: str) -> str:
        dialect = self._source_dialects.get(source)
        if dialect:
            return dialect
        try:
            return self._catalog.source(source).dialect
        except WardedError as exc:
            raise WardedError(
                ErrorCode.INTERNAL_ERROR, f"no dialect configured for source {source}"
            ) from exc

    def _allows_federation(self, source: str) -> bool:
        if source in self._source_federation:
            return self._source_federation[source]
        try:
            return self._catalog.source(source).federation
        except WardedError:
            return False  # unknown source: fail closed

    def _supports(self, ast: exp.Expr, dialect: str) -> bool:
        return profile(dialect).supports_full_outer_join or not _has_full_join(ast)

    @staticmethod
    def _foreign_function(ast: exp.Expr, written_in: str, dialect: str) -> str | None:
        """A function of ``ast`` (written in ``written_in``) that the ``dialect`` backend
        does not implement once rendered, if any. The guard checked the function against
        the dialect the SQL was written in; a single-source plan runs it elsewhere
        (security review F7), so it runs whole there only when every function exists."""
        prof = profile(dialect)
        if written_in == dialect or prof.functions is None:
            return None
        prepared = prof.prepare(ast)
        for node in prepared.find_all(exp.Func, exp.Binary):
            name = _rendered_function(node, prof.name)
            if name is not None and name not in prof.functions:
                return name
        return None

    @staticmethod
    def _foreign_construct(ast: exp.Expr, written_in: str, dialect: str) -> str | None:
        """A construct of ``ast`` (written in ``written_in``) that the ``dialect`` backend
        cannot run, if any (see ``_construct``)."""
        if written_in == dialect:
            return None
        for node in ast.walk():
            found = _construct(node, dialect)
            if found is not None:
                return found
        return None

    @staticmethod
    def _scans_for(governed: GovernedQuery, dialect: str) -> Mapping[str, GovernedScan]:
        """The governed scans as a backend of ``dialect`` reads them (see the module
        docstring: restricted scans are read without indexes where the profile asks)."""
        if not profile(dialect).unindexed_restricted_scans:
            return governed.scans
        return {
            sid: _unindexed(scan) if _restricted(scan) else scan
            for sid, scan in governed.scans.items()
        }

    # ------------------------------------------------------------------ entry point

    def plan(self, governed: GovernedQuery, page: PageSpec, ctx: CallContext) -> Plan:
        verify_seal(governed)
        _assert_bound(governed)
        warnings: list[str] = []
        if page.offset > 0 and not _is_ordered(governed):
            warnings.append(
                "unordered_pagination: the query has no ORDER BY, so pages may overlap or"
                " skip rows."
            )
        sources = sorted(governed.sources)
        pinned = governed.bound.pinned_source
        if not sources:
            if pinned is not None:
                return self._single(governed, page, ctx, pinned, warnings)
            return self._hub_only(governed, page, ctx, warnings)
        if len(sources) == 1:
            (source,) = sources
            dialect = self._dialect(source)
            foreign = self._foreign_function(governed.ast, governed.bound.dialect, dialect)
            construct = self._foreign_construct(governed.ast, governed.bound.dialect, dialect)
            hub = self._federation.enabled and self._allows_federation(source)
            if self._supports(governed.ast, dialect) and foreign is None and construct is None:
                mark = len(warnings)
                try:
                    return self._single(governed, page, ctx, source, warnings)
                except WardedError as error:
                    # SQLGlot cannot render a construct for this backend. SQL written for
                    # another dialect then runs in the federation engine, which speaks it.
                    written_elsewhere = governed.bound.dialect != dialect
                    if error.code is not ErrorCode.UNSUPPORTED_SQL or not written_elsewhere:
                        raise
                    if not hub:
                        raise
                    del warnings[mark:]
                    warnings.append(
                        f"Source {source!r} cannot run the query as written"
                        f" ({error.details.get('construct', 'unsupported construct')});"
                        " the query ran in the federation engine."
                    )
                    return self._federated(governed, page, ctx, warnings)
            if construct is not None:
                if not hub:
                    raise WardedError(
                        ErrorCode.UNSUPPORTED_SQL,
                        f"Source {source!r} cannot run {construct} and the federation engine"
                        " is not available for it.",
                        hint="Pin the query to the source and write it in its own dialect.",
                        details={"construct": construct, "source": source},
                    )
                warnings.append(
                    f"Source {source!r} cannot run {construct}; the query ran in the"
                    " federation engine."
                )
                return self._federated(governed, page, ctx, warnings)
            if foreign is not None:
                if not hub:
                    raise WardedError(
                        ErrorCode.FUNCTION_DENIED,
                        f"Source {source!r} has no function {foreign!r} and the federation"
                        " engine is not available for it.",
                        hint="Pin the query to the source and use its own functions.",
                        details={"function": foreign, "source": source},
                    )
                warnings.append(
                    f"Source {source!r} has no function {foreign!r}; the query ran in the"
                    " federation engine."
                )
                return self._federated(governed, page, ctx, warnings)
            if not hub:
                raise WardedError(
                    ErrorCode.UNSUPPORTED_SQL,
                    f"Source {source!r} cannot run FULL OUTER JOIN and the federation engine"
                    " is not available for it.",
                    details={"source": source},
                )
            warnings.append(
                f"Source {source!r} cannot run FULL OUTER JOIN; the join ran in the"
                " federation engine."
            )
            return self._federated(governed, page, ctx, warnings)
        if not self._federation.enabled:
            raise WardedError(
                ErrorCode.CROSS_SOURCE_DENIED,
                "Cross-source queries are disabled (federation.enabled is false).",
                hint="Query one source at a time, or use a semantic metric.",
                details={"sources": list(sources)},
            )
        refused = [s for s in sources if not self._allows_federation(s)]
        if refused:
            raise WardedError(
                ErrorCode.CROSS_SOURCE_DENIED,
                f"Source(s) {', '.join(refused)} do not allow cross-source joins.",
                hint="Query that source on its own (pinned), or use a semantic metric.",
                details={"sources": list(sources), "refused": list(refused)},
            )
        return self._federated(governed, page, ctx, warnings)

    # ------------------------------------------------------------------ single source

    def _single(
        self,
        governed: GovernedQuery,
        page: PageSpec,
        ctx: CallContext,
        source: str,
        warnings: list[str],
    ) -> Plan:
        dialect = self._dialect(source)
        inlined = inline_scans(governed.ast, self._scans_for(governed, dialect))
        paged = paginate(
            inlined, page_size=page.page_size, offset=page.offset, max_rows=page.max_rows
        )
        _no_scan_refs(paged)
        fragment = Fragment(
            fragment_id="f1",
            source=source,
            dialect=dialect,
            sql=render(paged, dialect=dialect),
            row_cap=page_take(page),
            scan_ids=tuple(sorted(governed.scans)),
            columns=tuple(governed.ast.named_selects),
            final=True,
        )
        return Plan(
            query_id=ctx.query_id,
            governed=governed,
            fragments=(fragment,),
            remainder_sql=None,
            page=page,
            federated=False,
            output=governed.output,
            warnings=tuple(warnings),
        )

    def _hub_only(
        self, governed: GovernedQuery, page: PageSpec, ctx: CallContext, warnings: list[str]
    ) -> Plan:
        """A query that reads no relation (``SELECT 1``) runs in the empty hub engine."""
        tree = governed.ast.copy()
        _no_scan_refs(tree)
        paged = paginate(tree, page_size=page.page_size, offset=page.offset, max_rows=page.max_rows)
        return Plan(
            query_id=ctx.query_id,
            governed=governed,
            fragments=(),
            remainder_sql=render(paged, dialect=HUB_DIALECT),
            page=page,
            federated=False,
            output=governed.output,
            warnings=tuple(warnings),
        )

    # ------------------------------------------------------------------ cross source

    def _federated(
        self, governed: GovernedQuery, page: PageSpec, ctx: CallContext, warnings: list[str]
    ) -> Plan:
        tree = governed.ast.copy()
        names = _FragmentNames(tree)
        fragments: list[Fragment] = []
        with_ = tree.args.get("with_")
        if isinstance(with_, exp.With) and not with_.args.get("recursive"):
            self._push_ctes(tree, with_, governed, names, fragments)
        self._push_scans(tree, governed, names, fragments, warnings)
        _no_scan_refs(tree)
        paged = paginate(tree, page_size=page.page_size, offset=page.offset, max_rows=page.max_rows)
        return Plan(
            query_id=ctx.query_id,
            governed=governed,
            fragments=tuple(fragments),
            remainder_sql=render(paged, dialect=HUB_DIALECT),
            page=page,
            federated=True,
            output=governed.output,
            warnings=tuple(warnings),
        )

    def _scan(self, governed: GovernedQuery, scan_id: str) -> GovernedScan:
        scan = governed.scans.get(scan_id)
        if scan is None:
            raise WardedError(ErrorCode.INTERNAL_ERROR, f"scan {scan_id} has no governed select")
        return scan

    def _push_ctes(
        self,
        tree: exp.Expr,
        with_: exp.With,
        governed: GovernedQuery,
        names: _FragmentNames,
        fragments: list[Fragment],
    ) -> None:
        ctes: list[exp.CTE] = [c for c in with_.expressions if isinstance(c, exp.CTE)]
        order = [c.alias_or_name.lower() for c in ctes]
        by_name: dict[str, exp.CTE] = {}
        deps: dict[str, list[str]] = {}
        source_of: dict[str, str | None] = {}  # CTE -> its single source when pushable
        for key, cte in zip(order, ctes, strict=True):
            body = cte.this
            sources = {self._scan(governed, sid).source for sid, _ in iter_scan_refs(body)}
            cte_deps = [k for k in order[: order.index(key)] if k in _table_names(body)]
            for dep in cte_deps:
                dep_source = source_of.get(dep)
                sources.add(dep_source if dep_source is not None else "\x00not-pushable")
            pushable = len(sources) == 1 and "\x00not-pushable" not in sources
            single = next(iter(sources)) if pushable else None
            if single is not None and (
                not self._supports(body, self._dialect(single))
                or self._foreign_function(body, governed.bound.dialect, self._dialect(single))
                or self._foreign_construct(body, governed.bound.dialect, self._dialect(single))
            ):
                single = None
            by_name[key], deps[key], source_of[key] = cte, cte_deps, single

        referenced: set[str] = set()
        for table in tree.find_all(exp.Table):
            if table.args.get("db") or table.args.get("catalog"):
                continue
            owner = table.find_ancestor(exp.CTE)
            owner_key = owner.alias_or_name.lower() if owner is not None else ""
            if by_name.get(owner_key) is owner and source_of.get(owner_key) is not None:
                continue  # read inside a pushed CTE: travels with that fragment
            referenced.add(table.name.lower())

        pushed: set[str] = set()
        for key in order:
            source = source_of[key]
            if source is None:
                continue
            pushed.add(key)
            if key not in referenced:
                continue  # only read by other pushed CTEs (or dead): no fragment of its own
            cte = by_name[key]
            closure: set[str] = set()
            stack = list(deps[key])
            while stack:
                dep = stack.pop()
                if dep not in closure:
                    closure.add(dep)
                    stack.extend(deps[dep])
            body = cte.this.copy()
            dep_ctes = [by_name[k].copy() for k in order if k in closure]
            if dep_ctes:
                inner = body.args.get("with_")
                if isinstance(inner, exp.With):
                    inner.set("expressions", [*dep_ctes, *inner.expressions])
                else:
                    body.set("with_", exp.With(expressions=dep_ctes))
            scan_ids = tuple(sorted({sid for sid, _ in iter_scan_refs(body)}))
            dialect = self._dialect(source)
            fragment_ast = inline_scans(body, self._scans_for(governed, dialect))
            _no_scan_refs(fragment_ast)
            fid = names.next()
            fragments.append(
                Fragment(
                    fragment_id=fid,
                    source=source,
                    dialect=dialect,
                    sql=render(fragment_ast, dialect=dialect),
                    row_cap=self._limits.fragment_max_rows,
                    scan_ids=scan_ids,
                    columns=tuple(cte.this.named_selects),
                )
            )
            cte.set("this", exp.select("*").from_(exp.Table(this=exp.to_identifier(fid))))

        remaining = [
            c for k, c in zip(order, ctes, strict=True) if k not in pushed or k in referenced
        ]
        if remaining:
            with_.set("expressions", remaining)
        else:
            tree.set("with_", None)

    def _pushed_conjuncts(self, table: exp.Table, alias: str, use: _ColumnUse) -> list[exp.Expr]:
        parent = table.parent
        if isinstance(parent, exp.From):
            join: exp.Join | None = None
        elif isinstance(parent, exp.Join):
            join = parent
        else:
            return []
        select = parent.parent
        if not isinstance(select, exp.Select):
            return []
        scope = use.scope_of.get(id(select))
        if scope is None or scope.sources.get(alias) is not table:
            return []
        joins = select.args.get("joins") or []
        if any((j.side or "").upper() in _UNSAFE_JOIN_SIDES for j in joins):
            return []
        if any(str(j.args.get("method") or "").upper() in _ORDERED_JOIN_METHODS for j in joins):
            return []  # filtering a side would change which rows an ASOF/POSITIONAL join pairs
        if join is not None and (
            (join.side or "") != "" or (join.kind or "").upper() not in _PLAIN_JOIN_KINDS
        ):
            return []  # null-supplying side of an outer join, or a semi/anti/asof join
        where = select.args.get("where")
        if not isinstance(where, exp.Where):
            return []
        return [c for c in _conjuncts(where.this) if _pushable(c, alias)]

    def _push_scans(
        self,
        tree: exp.Expr,
        governed: GovernedQuery,
        names: _FragmentNames,
        fragments: list[Fragment],
        warnings: list[str],
    ) -> None:
        refs = list(iter_scan_refs(tree))
        if not refs:
            return
        use = _ColumnUse(tree)
        planned: list[tuple[exp.Table, Fragment, str]] = []
        for scan_id, table in refs:
            scan = self._scan(governed, scan_id)
            alias = table.alias_or_name
            governed_columns = list(scan.select.named_selects)
            columns = use.columns_for(table, governed_columns)
            conjuncts = self._pushed_conjuncts(table, alias, use) if use.ok else []
            fragment_ast = exp.select(
                *(exp.column(c, table=alias, quoted=True) for c in columns)
            ).from_(make_scan_ref(scan_id, alias))
            if conjuncts:
                fragment_ast = fragment_ast.where(exp.and_(*(c.copy() for c in conjuncts)))
            dialect = self._dialect(scan.source)
            inlined = inline_scans(fragment_ast, self._scans_for(governed, dialect))
            _no_scan_refs(inlined)
            fid = names.next()
            fragment = Fragment(
                fragment_id=fid,
                source=scan.source,
                dialect=dialect,
                sql=render(inlined, dialect=dialect),
                row_cap=self._limits.fragment_max_rows,
                scan_ids=(scan_id,),
                columns=tuple(columns),
            )
            planned.append((table, fragment, alias))
            if not conjuncts:
                warnings.append(
                    f"Fragment {fid} reads every governed row of {scan.address} from"
                    f" {scan.source} (no filter could be pushed down)."
                )
        for table, fragment, alias in planned:
            fragments.append(fragment)
            table.replace(
                exp.Table(
                    this=exp.to_identifier(fragment.fragment_id),
                    alias=exp.TableAlias(this=exp.to_identifier(alias, quoted=True)),
                )
            )
