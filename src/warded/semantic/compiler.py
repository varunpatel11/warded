"""Compile semantic queries into bound canonical SQL. Owner: WP-3.

Algorithm (docs/DESIGN.md section 8):

1. Resolve metrics by name among visible metrics (``model.metric`` qualifies). All
   metrics must belong to one model; dimensions and filter fields resolve inside it as
   ``dataset.field``. Expand ratio/derived metrics to their simple inputs.
2. Group simple metrics into *legs* by base dataset (the dataset of their measure).
3. For each leg, find join paths from the base dataset to every dataset a dimension,
   filter, measure expression or metric filter needs: breadth-first over relationships,
   following ManyToOne/OneToOne only (OneToMany -> FANOUT_RISK; none -> NO_JOIN_PATH;
   two shortest paths -> AMBIGUOUS_JOIN_PATH). Joins are LEFT JOINs.
4. Each leg is ``SELECT <dims>, <aggregates> FROM <scan refs> ... WHERE <filters and
   metric filters> GROUP BY <dims>``. Time dimensions are truncated with
   ``warded.sql.dialects.truncate_time`` when ``time_grain`` is set (INVALID_GRAIN if no
   time dimension is requested or the grain is not allowed for it).
5. One leg: compute ratio/derived metrics in the same SELECT. Several legs: one CTE per
   leg, then FULL OUTER JOIN the legs on all dimension columns with null-safe equality,
   ``COALESCE(x, 0)`` for additive measures (NULL otherwise), and compute ratio/derived
   metrics on top. Ratios render ``CAST(n AS DOUBLE) / NULLIF(d, 0)``.
6. ORDER BY as requested (default: dimensions ascending), then the user ``limit``.
   Output columns are named as requested: ``revenue``, ``customers.region``,
   ``orders.order_date__month`` for a truncated time dimension.

Every physical relation becomes a scan reference, one per use, so the policy engine
governs each. The compiler never checks grants.

Metric filters: when every metric of a leg has the same filter it goes into the leg's
WHERE. Otherwise the leg's WHERE is the OR of the filters (none if a metric is
unfiltered) and each filtered aggregate reads ``CASE WHEN <filter> THEN <arg> END``.
"""

from __future__ import annotations

import difflib
from collections.abc import Sequence
from dataclasses import dataclass, field

from sqlglot import exp

from warded.contracts import Filter, SemanticQuerySpec
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Catalog, FieldVisibility, SemanticRegistry, Visibility
from warded.ir import (
    BoundQuery,
    RequestedObject,
    ScanRef,
    SemanticLeg,
    SemanticTrace,
    make_scan_ref,
)
from warded.semantic._model import FieldSpec, MetricSpec, ModelSpec, field_refs
from warded.semantic.registry import SemanticRegistryImpl, simple_inputs
from warded.sql.dialects import truncate_time
from warded.types import (
    CANONICAL_DIALECT,
    FilterOp,
    JsonValue,
    QueryMode,
    RelationKind,
    SortDirection,
    TimeGrain,
    split_path,
)

__all__ = ["SemanticCompilerImpl", "truncate"]


def truncate(expr: exp.Expr, grain: TimeGrain) -> exp.Expr:
    """The canonical period start of ``expr`` at ``grain``
    (``warded.sql.dialects.truncate_time``: Monday weeks, rendered per dialect)."""
    return truncate_time(expr, grain)


@dataclass(frozen=True, slots=True)
class _Dim:
    written: str
    dataset: str
    field: FieldSpec
    output: str
    grain: TimeGrain | None


@dataclass
class _Leg:
    leg_id: str
    base: str
    metrics: list[str] = field(default_factory=list)


def _ident(name: str) -> exp.Identifier:
    return exp.to_identifier(name, quoted=True)


def _col(table: str, name: str) -> exp.Column:
    return exp.Column(this=_ident(name), table=_ident(table))


def _and(parts: Sequence[exp.Expr]) -> exp.Expr | None:
    if not parts:
        return None
    out = parts[0]
    for p in parts[1:]:
        out = exp.And(this=_paren(out), expression=_paren(p))
    return out


def _paren(e: exp.Expr) -> exp.Expr:
    return exp.Paren(this=e) if isinstance(e, exp.Connector) else e


def _literal(value: JsonValue, what: str) -> exp.Expr:
    if value is None or isinstance(value, (list, dict)):
        raise WardedError(
            ErrorCode.INVALID_SEMANTIC_QUERY, f"Filter on {what} needs scalar values."
        )
    return exp.convert(value)


class SemanticCompilerImpl:
    """Implements ``warded.interfaces.SemanticCompiler``. Stateless per call; safe for
    concurrent use."""

    def __init__(self, registry: SemanticRegistry, catalog: Catalog) -> None:
        if not isinstance(registry, SemanticRegistryImpl):
            raise TypeError("SemanticCompilerImpl needs the registry from build_registry")
        self._registry = registry
        self._catalog = catalog

    # ------------------------------------------------------------------ entry

    def compile(
        self,
        query: SemanticQuerySpec,
        *,
        visible: Visibility,
        fields: FieldVisibility | None = None,
    ) -> BoundQuery:
        if not query.metrics:
            raise WardedError(
                ErrorCode.INVALID_SEMANTIC_QUERY,
                "A semantic query needs at least one metric.",
                hint="Name one or more metrics, e.g. metrics: ['revenue'].",
            )
        resolved = [self._metric(name, visible) for name in query.metrics]
        model = resolved[0][0]
        if any(m is not model for m, _ in resolved):
            models = sorted({f"{m.domain}.{m.name}" for m, _ in resolved})
            raise WardedError(
                ErrorCode.INVALID_SEMANTIC_QUERY,
                f"All metrics must come from one model; got {', '.join(models)}.",
            )
        metrics = [spec for _, spec in resolved]
        names = [m.name for m in metrics]
        if len(set(names)) != len(names):
            raise WardedError(ErrorCode.INVALID_SEMANTIC_QUERY, "A metric is requested twice.")
        return _Compilation(model, metrics, query, visible, fields).run()

    def _metric(self, name: str, visible: Visibility) -> tuple[ModelSpec, MetricSpec]:
        try:
            parts = split_path(name)
        except ValueError:
            parts = ()
        pool = [(m, s) for m, s in self._registry.metric_specs() if visible(s.address.path)]
        hits: list[tuple[ModelSpec, MetricSpec]] = []
        if 1 <= len(parts) <= 4:
            for exact in (True, False):
                for m, s in pool:
                    tail = s.address.path.parts[-len(parts) :]
                    if (
                        (tail == parts)
                        if exact
                        else (tuple(p.lower() for p in tail) == tuple(p.lower() for p in parts))
                    ):
                        hits.append((m, s))
                if hits:
                    break
        if len(hits) == 1:
            return hits[0]
        if len(hits) > 1:
            raise WardedError(
                ErrorCode.AMBIGUOUS_NAME,
                f"Metric {name!r} exists in several models.",
                candidates=sorted(str(s.address) for _, s in hits),
            )
        close = difflib.get_close_matches(name, sorted({s.name for _, s in pool}), n=3)
        raise WardedError(
            ErrorCode.UNKNOWN_METRIC,
            f"No visible metric named {name!r}.",
            candidates=[str(s.address) for _, s in pool if s.name in close],
        )


class _Compilation:
    def __init__(
        self,
        model: ModelSpec,
        metrics: list[MetricSpec],
        query: SemanticQuerySpec,
        visible: Visibility,
        fields: FieldVisibility | None = None,
    ) -> None:
        self.model = model
        self.metrics = metrics
        self.query = query
        self.visible = visible
        self.fields = fields
        self.scans: dict[str, ScanRef] = {}
        self.requested: dict[str, set[str]] = {}
        self.leg_aggs: dict[str, exp.Expr] = {}
        self.leg_of: dict[str, str] | None = None
        self.out_exprs: dict[str, exp.Expr] = {}

    # ------------------------------------------------------------------ resolution

    def _shown(self, dataset: str, spec: FieldSpec | None) -> bool:
        """A field the caller may use: not hidden by the model, in a discoverable dataset,
        and not reading a column restricted tags hide from the caller."""
        if spec is None or spec.hidden:
            return False
        address = self.model.datasets[dataset].address
        if not self.visible(address.path):
            return False
        return self.fields is None or self.fields(address, spec.name)

    def field_ref(self, written: str, role: str) -> tuple[str, FieldSpec]:
        model = self.model
        parts = written.split(".")
        if len(parts) == 2:
            ds, name = parts
            spec = model.lookup_field(ds, name)
            hits = [(ds, spec)] if spec is not None else []
        elif len(parts) == 1:
            hits = [
                (ds.name, ds.fields[written])
                for ds in model.datasets.values()
                if written in ds.fields and self._shown(ds.name, ds.fields[written])
            ]
            if len(hits) > 1:
                raise WardedError(
                    ErrorCode.AMBIGUOUS_NAME,
                    f"{role.capitalize()} {written!r} exists in several datasets.",
                    candidates=sorted(f"{d}.{written}" for d, _ in hits),
                )
        else:
            hits = []
        found = [(d, s) for d, s in hits if s is not None and self._shown(d, s)]
        if not found:
            raise WardedError(
                ErrorCode.UNKNOWN_DIMENSION,
                f"No visible field {written!r} in model {model.name!r}.",
                hint="Write dimensions as 'dataset.field'; describe a metric to list them.",
                candidates=self._candidates(written),
            )
        ds, spec = found[0]
        self.requested.setdefault(ds, set()).add(spec.name)
        return ds, spec

    def _candidates(self, written: str) -> list[str]:
        pool = [
            f"{d.name}.{f.name}"
            for d in self.model.datasets.values()
            for f in d.fields.values()
            if self._shown(d.name, f)
        ]
        return difflib.get_close_matches(written, pool, n=3)

    # ------------------------------------------------------------------ main

    def run(self) -> BoundQuery:
        q = self.query
        dims = self._dims()
        filters = [(f, *self.field_ref(f.field, "filter field")) for f in q.filters]
        simple = self._simple_metrics()
        legs = self._legs(simple)
        multi = len(legs) > 1
        if multi:
            self.leg_of = {name: leg.leg_id for leg in legs for name in leg.metrics}
        leg_selects: list[tuple[_Leg, exp.Select]] = []
        trace_legs: list[SemanticLeg] = []
        for leg in legs:
            select = self._leg_select(leg, dims, filters, multi)
            leg_selects.append((leg, select))
            trace_legs.append(
                SemanticLeg(
                    leg_id=leg.leg_id,
                    metrics=tuple(leg.metrics),
                    base_dataset=self.model.datasets[leg.base].address,
                    sources=frozenset(
                        s.address.source for s in self.scans.values() if s.leg_id == leg.leg_id
                    ),
                )
            )
        ast = self._combine(leg_selects, dims) if multi else leg_selects[0][1]
        order = self._order(dims)
        if order:
            ast.set("order", exp.Order(expressions=order))
        if q.limit is not None:
            ast = ast.limit(q.limit, copy=False)
        outputs = tuple([d.output for d in dims] + [m.name for m in self.metrics])
        requested: list[RequestedObject] = [
            RequestedObject(address=m.address, kind=RelationKind.METRIC) for m in self.metrics
        ]
        for ds_name, cols in self.requested.items():
            requested.append(
                RequestedObject(
                    address=self.model.datasets[ds_name].address,
                    kind=RelationKind.MODEL,
                    columns=frozenset(cols),
                )
            )
        trace = SemanticTrace(
            model=self.model.info.path,
            metrics=tuple(m.address for m in self.metrics),
            dimensions=tuple(f"{d.dataset}.{d.field.name}" for d in dims),
            time_grain=q.time_grain,
            legs=tuple(trace_legs),
        )
        return BoundQuery(
            mode=QueryMode.SEMANTIC,
            ast=ast,
            dialect=CANONICAL_DIALECT,
            scans=dict(self.scans),
            requested=tuple(requested),
            semantic=trace,
            output_names=outputs,
            has_order_by=bool(order),
            user_limit=q.limit,
            input_sql=ast.sql(dialect=CANONICAL_DIALECT),
        )

    def _dims(self) -> list[_Dim]:
        q = self.query
        dims: list[_Dim] = []
        for written in q.dimensions:
            ds, spec = self.field_ref(written, "dimension")
            grain: TimeGrain | None = None
            if q.time_grain is not None and spec.is_time:
                if q.time_grain not in spec.time_grains:
                    allowed = ", ".join(g.value for g in spec.time_grains)
                    raise WardedError(
                        ErrorCode.INVALID_GRAIN,
                        f"Grain {q.time_grain.value!r} is not allowed for {ds}.{spec.name}"
                        f" (allowed: {allowed}).",
                    )
                grain = q.time_grain
            output = f"{ds}.{spec.name}" + (f"__{grain.value}" if grain else "")
            if any(d.output == output for d in dims):
                raise WardedError(
                    ErrorCode.INVALID_SEMANTIC_QUERY, f"Dimension {written!r} is requested twice."
                )
            dims.append(_Dim(written, ds, spec, output, grain))
        if q.time_grain is not None and not any(d.grain for d in dims):
            raise WardedError(
                ErrorCode.INVALID_GRAIN,
                f"time_grain {q.time_grain.value!r} needs a time dimension.",
                hint="Add a time field such as the metric's time dimension to dimensions.",
            )
        return dims

    def _simple_metrics(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for m in self.metrics:
            for pair in simple_inputs(self.model, m.name):
                if pair not in out:
                    out.append(pair)
        return out

    def _legs(self, simple: list[tuple[str, str]]) -> list[_Leg]:
        legs: dict[str, _Leg] = {}
        for base, name in simple:
            if base not in legs:
                legs[base] = _Leg(leg_id=f"l{len(legs) + 1}", base=base)
            legs[base].metrics.append(name)
        return list(legs.values())

    # ------------------------------------------------------------------ one leg

    def _leg_select(
        self,
        leg: _Leg,
        dims: list[_Dim],
        filters: list[tuple[Filter, str, FieldSpec]],
        multi: bool,
    ) -> exp.Select:
        model = self.model
        specs = [model.metrics[n] for n in leg.metrics]
        needed: set[str] = {d.dataset for d in dims} | {ds for _, ds, _ in filters}
        for s in specs:
            assert s.measure is not None
            measure = model.datasets[s.measure[0]].measures[s.measure[1]]
            refs = field_refs(measure.expr, leg.base)
            if s.filter is not None:
                refs += field_refs(s.filter, leg.base)
            if self.fields is not None and any(
                ds in model.datasets and not self.fields(model.datasets[ds].address, name)
                for ds, name in refs
            ):
                # The metric aggregates a column restricted tags hide from the caller: it
                # is as unknown as the column, and the column is never named.
                raise WardedError(ErrorCode.UNKNOWN_METRIC, f"No visible metric named {s.name!r}.")
            needed |= {ds for ds, _ in refs}
        steps = model.join_plan(leg.base, needed)
        aliases: dict[str, str] = {}
        for ds in [leg.base, *(st.target for st in steps)]:
            aliases[ds] = f"{ds}_{leg.leg_id}" if multi else ds
            scan_id = f"s{len(self.scans) + 1}"
            self.scans[scan_id] = ScanRef(
                scan_id=scan_id,
                address=model.datasets[ds].physical.address,
                alias=aliases[ds],
                leg_id=leg.leg_id,
            )
        scan_of = {s.alias: sid for sid, s in self.scans.items() if s.leg_id == leg.leg_id}

        def alias_of(ds: str) -> str:
            return aliases[ds]

        select = exp.Select()
        select.set(
            "from_", exp.From(this=make_scan_ref(scan_of[aliases[leg.base]], aliases[leg.base]))
        )
        for st in steps:
            on = _and(
                [
                    exp.EQ(
                        this=model.expand(exp.column(sc, table=st.source), leg.base, alias_of),
                        expression=model.expand(
                            exp.column(tc, table=st.target), leg.base, alias_of
                        ),
                    )
                    for sc, tc in zip(st.source_cols, st.target_cols, strict=True)
                ]
            )
            join = exp.Join(
                this=make_scan_ref(scan_of[aliases[st.target]], aliases[st.target]), on=on
            )
            join.set("side", "LEFT")
            select.append("joins", join)

        dim_exprs: list[exp.Expr] = []
        for i, d in enumerate(dims):
            e = model.expand(exp.column(d.field.name, table=d.dataset), leg.base, alias_of)
            if d.grain is not None:
                e = truncate(e, d.grain)
            dim_exprs.append(e)
            select.append(
                "expressions", exp.alias_(e.copy(), f"d{i}" if multi else d.output, quoted=True)
            )

        where: list[exp.Expr] = [
            self._filter(f, model.expand(exp.column(spec.name, table=ds), leg.base, alias_of))
            for f, ds, spec in filters
        ]
        filter_sql = {s.filter.sql() if s.filter is not None else None for s in specs}
        shared = len(filter_sql) == 1
        metric_filters: dict[str, exp.Expr] = {}
        for s in specs:
            if s.filter is not None:
                metric_filters[s.name] = model.expand(s.filter, leg.base, alias_of)
        if shared and metric_filters:
            where.append(next(iter(metric_filters.values())))
        elif not shared and len(metric_filters) == len(specs):
            ors = list(metric_filters.values())
            disj = ors[0]
            for o in ors[1:]:
                disj = exp.Or(this=_paren(disj), expression=_paren(o))
            where.append(disj)
        cond = _and(where)
        if cond is not None:
            select.set("where", exp.Where(this=cond))

        for s in specs:
            assert s.measure is not None
            ds, mname = s.measure
            agg = model.expand(model.datasets[ds].measures[mname].expr, ds, alias_of)
            if not shared and s.name in metric_filters:
                agg = _filter_aggregates(agg, metric_filters[s.name])
            self.leg_aggs[s.name] = agg
            if multi:
                select.append("expressions", exp.alias_(agg.copy(), f"m_{s.name}", quoted=True))
        if dim_exprs:
            select.set("group", exp.Group(expressions=[e.copy() for e in dim_exprs]))
        if not multi:
            for m in self.metrics:
                select.append(
                    "expressions", exp.alias_(self._metric_expr(m.name, None), m.name, quoted=True)
                )
            self.out_exprs = {d.output: e for d, e in zip(dims, dim_exprs, strict=True)}
        return select

    def _filter(self, f: Filter, e: exp.Expr) -> exp.Expr:
        op, v, what = f.op, f.value, f.field
        if op == FilterOp.IS_NULL:
            return exp.Is(this=e, expression=exp.Null())
        if op == FilterOp.IS_NOT_NULL:
            return exp.Not(this=exp.Is(this=e, expression=exp.Null()))
        if op == FilterOp.BETWEEN:
            assert isinstance(v, list)
            return exp.Between(this=e, low=_literal(v[0], what), high=_literal(v[1], what))
        if op in (FilterOp.IN, FilterOp.NOT_IN):
            assert isinstance(v, list)
            inn = exp.In(this=e, expressions=[_literal(x, what) for x in v])
            return inn if op == FilterOp.IN else exp.Not(this=inn)
        lit = _literal(v, what)
        binary: dict[FilterOp, type[exp.Binary]] = {
            FilterOp.EQ: exp.EQ,
            FilterOp.NE: exp.NEQ,
            FilterOp.LT: exp.LT,
            FilterOp.LE: exp.LTE,
            FilterOp.GT: exp.GT,
            FilterOp.GE: exp.GTE,
            FilterOp.LIKE: exp.Like,
            FilterOp.NOT_LIKE: exp.Like,
        }
        node = binary[op](this=e, expression=lit)
        return exp.Not(this=node) if op == FilterOp.NOT_LIKE else node

    # ------------------------------------------------------------------ metrics on top

    def _metric_expr(self, name: str, legs: dict[str, str] | None) -> exp.Expr:
        """Expression of a metric: inline aggregates (one leg) or leg CTE columns."""
        m = self.model.metrics[name]
        if m.type == "simple":
            if legs is None:
                return self.leg_aggs[name].copy()
            assert m.measure is not None
            ds, mname = m.measure
            col = _col(legs[name], f"m_{name}")
            if self.model.datasets[ds].measures[mname].additive:
                return exp.Coalesce(this=col, expressions=[exp.Literal.number(0)])
            return col
        if m.type == "ratio":
            assert m.numerator is not None
            assert m.denominator is not None
            num = self._metric_expr(m.numerator, legs)
            den = self._metric_expr(m.denominator, legs)
            return exp.Div(
                this=exp.Cast(this=num, to=exp.DataType.build("DOUBLE")),
                expression=exp.Nullif(this=den, expression=exp.Literal.number(0)),
            )
        assert m.expression is not None

        def sub(node: exp.Expr) -> exp.Expr:
            if isinstance(node, exp.Column):
                return exp.Paren(this=self._metric_expr(node.name, legs))
            return node

        return m.expression.copy().transform(sub, copy=False)

    def _combine(self, leg_selects: list[tuple[_Leg, exp.Select]], dims: list[_Dim]) -> exp.Select:
        leg_of = self.leg_of
        ids = [leg.leg_id for leg, _ in leg_selects]
        outer = exp.Select()
        outer.set("from_", exp.From(this=exp.Table(this=_ident(ids[0]))))
        for k, lid in enumerate(ids[1:], start=1):
            table = exp.Table(this=_ident(lid))
            if dims:
                conds = []
                for i in range(len(dims)):
                    left = _coalesced([_col(x, f"d{i}") for x in ids[:k]])
                    conds.append(exp.NullSafeEQ(this=left, expression=_col(lid, f"d{i}")))
                join = exp.Join(this=table, on=_and(conds))
                join.set("side", "FULL")
                join.set("kind", "OUTER")
            else:
                join = exp.Join(this=table)
                join.set("kind", "CROSS")
            outer.append("joins", join)
        self.out_exprs = {}
        for i, d in enumerate(dims):
            e = _coalesced([_col(x, f"d{i}") for x in ids])
            self.out_exprs[d.output] = e
            outer.append("expressions", exp.alias_(e.copy(), d.output, quoted=True))
        for m in self.metrics:
            outer.append(
                "expressions", exp.alias_(self._metric_expr(m.name, leg_of), m.name, quoted=True)
            )
        with_ = exp.With(
            expressions=[
                exp.CTE(this=sel, alias=exp.TableAlias(this=_ident(leg.leg_id)))
                for leg, sel in leg_selects
            ]
        )
        outer.set("with_", with_)
        return outer

    def _order(self, dims: list[_Dim]) -> list[exp.Ordered]:
        legs = self.leg_of
        items = self.query.order_by
        out: list[exp.Ordered] = []
        if not items:
            return [exp.Ordered(this=self.out_exprs[d.output].copy(), desc=False) for d in dims]
        for ob in items:
            target: exp.Expr | None = None
            for d in dims:
                if ob.field in (d.written, d.output, f"{d.dataset}.{d.field.name}"):
                    target = self.out_exprs[d.output]
            for m in self.metrics:
                if ob.field in (m.name, str(m.address)):
                    target = self._metric_expr(m.name, legs)
            if target is None:
                raise WardedError(
                    ErrorCode.INVALID_SEMANTIC_QUERY,
                    f"order_by {ob.field!r} is not a requested metric or dimension.",
                )
            out.append(exp.Ordered(this=target.copy(), desc=ob.direction == SortDirection.DESC))
        return out


def _coalesced(cols: list[exp.Column]) -> exp.Expr:
    if len(cols) == 1:
        return cols[0]
    return exp.Coalesce(this=cols[0], expressions=list(cols[1:]))


def _filter_aggregates(agg: exp.Expr, cond: exp.Expr) -> exp.Expr:
    """Apply a metric filter inside every aggregate: ``SUM(x)`` -> ``SUM(CASE WHEN c THEN x
    END)``; ``COUNT(*)`` -> ``COUNT(CASE WHEN c THEN 1 END)``."""

    def gate(arg: exp.Expr) -> exp.Expr:
        if isinstance(arg, exp.Star):
            arg = exp.Literal.number(1)
        return exp.Case(ifs=[exp.If(this=cond.copy(), true=arg)])

    for node in list(agg.find_all(exp.AggFunc)):
        inner = node.this
        if isinstance(inner, exp.Distinct):
            inner.set("expressions", [gate(x) for x in inner.expressions])
        elif isinstance(inner, exp.Expr):
            node.set("this", gate(inner))
    return agg
