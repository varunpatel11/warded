"""Build and validate the semantic registry from model files. Owner: WP-3.

Validation (each failure is CONFIG_INVALID naming file and key path):

- every dataset ``source`` resolves to an exposed physical relation (``physical``)
- every field expression parses in the canonical dialect and references only columns
  of the dataset's relation; field ``datatype`` defaults to the column's type
- measures are aggregate expressions over the dataset's fields, or over fields of
  datasets reachable many-to-one (``dataset.field``); ``additive`` is inferred
  (SUM, COUNT without DISTINCT) unless given
- simple metrics name an existing ``dataset.measure``; ratio/derived metrics reference
  existing metrics; no cycles; ``filter`` parses and references reachable fields
- relationship columns exist on both sides; ``time_dimension`` and
  ``default_time_dimension`` name time fields
- Ossie dataset-scoped ``metrics`` are treated as measures

Namespace: datasets become ``semantic.<domain>.<model>.<dataset>`` (kind MODEL, columns
= non-hidden fields) and metrics ``semantic.<domain>.<model>.<metric>`` (kind METRIC).

A dataset with no declared fields exposes every physical column as a field. A time
field (Date, DateTime) over a non-time physical column, such as SQLite text dates, is
cast to its declared type once, in the field expression.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Sequence
from pathlib import Path

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError

from warded.config.loader import LoadedModel
from warded.config.models import (
    AIContext,
    DatasetDef,
    Expression,
    FieldDef,
    MeasureDef,
    MetricDef,
    SemanticModelFile,
)
from warded.errors import ErrorCode, WardedError
from warded.interfaces import SemanticRegistry
from warded.ir import (
    DatasetView,
    FieldView,
    MeasureView,
    MetricView,
    ModelInfo,
    RelationshipView,
)
from warded.semantic._model import (
    DatasetSpec,
    EdgeSpec,
    FieldSpec,
    MeasureSpec,
    MetricSpec,
    ModelSpec,
    aggregates_in,
    field_refs,
)
from warded.types import (
    CANONICAL_DIALECT,
    SEMANTIC_SOURCE,
    Address,
    ColumnInfo,
    DataType,
    JsonValue,
    NamespacePath,
    Relation,
    RelationKind,
    TimeGrain,
)

__all__ = ["SemanticRegistryImpl", "build_registry", "metric_inputs", "parse_canonical"]

_ALL_GRAINS = tuple(TimeGrain)
_CAST_TYPE = {
    DataType.DATE: exp.DataType.Type.DATE,
    DataType.DATETIME: exp.DataType.Type.TIMESTAMP,
    DataType.DATETIME_TZ: exp.DataType.Type.TIMESTAMPTZ,
}


def parse_canonical(sql: str) -> exp.Expr:
    """Parse one canonical (DuckDB) expression. Raises ``ParseError`` or ``ValueError``."""
    tree = sqlglot.parse_one(sql, dialect=CANONICAL_DIALECT)
    if isinstance(tree, exp.Query) or tree.find(exp.Query) is not None:
        raise ValueError("subqueries are not allowed in model expressions")
    return tree


def _expression_sql(e: Expression) -> str | None:
    if e.sql is not None:
        return e.sql
    for d in e.nonportable_dialects:
        if d.dialect.lower() == CANONICAL_DIALECT:
            return d.expression
    return None


def _ctx(ai: AIContext | None) -> tuple[tuple[str, ...], str | None]:
    if ai is None:
        return (), None
    return tuple(ai.synonyms), ai.instructions


class _Problems:
    def __init__(self) -> None:
        self.items: list[tuple[str, str, str]] = []

    def add(self, file: Path, loc: str, msg: str) -> None:
        self.items.append((str(file), loc, msg))

    def raise_if_any(self) -> None:
        if not self.items:
            return
        file, loc, msg = self.items[0]
        more = f" (+{len(self.items) - 1} more)" if len(self.items) > 1 else ""
        errors: list[JsonValue] = [{"file": f, "loc": lo, "msg": m} for f, lo, m in self.items]
        raise WardedError(
            ErrorCode.CONFIG_INVALID, f"{file}: {loc}: {msg}{more}", details={"errors": errors}
        )


# =========================================================================== registry


class SemanticRegistryImpl:
    """Implements ``warded.interfaces.SemanticRegistry``. Immutable after construction,
    so it is safe for concurrent readers."""

    def __init__(self, models: Sequence[ModelSpec]) -> None:
        self._models = {(m.domain, m.name): m for m in models}
        self._datasets: dict[Address, tuple[ModelSpec, DatasetSpec]] = {}
        self._metrics: dict[Address, tuple[ModelSpec, MetricSpec]] = {}
        rels: list[Relation] = []
        for m in models:
            for ds in m.datasets.values():
                self._datasets[ds.address] = (m, ds)
                rels.append(_dataset_relation(m, ds))
            for mt in m.metrics.values():
                self._metrics[mt.address] = (m, mt)
                rels.append(_metric_relation(m, mt))
        self._relations = tuple(rels)
        digest = hashlib.sha256()
        for rel in sorted(rels, key=lambda r: r.address):
            cols = [[c.name, str(c.data_type)] for c in rel.columns]
            payload = [str(rel.address), rel.description, cols, rel.extra]
            digest.update(json.dumps(payload, sort_keys=True).encode())
        self._version = "sha256:" + digest.hexdigest()[:32]

    # ------------------------------------------------------------------ protocol

    @property
    def version(self) -> str:
        return self._version

    def models(self) -> Sequence[ModelInfo]:
        return [m.info for m in self._models.values()]

    def relations(self) -> Sequence[Relation]:
        return self._relations

    def dataset(self, address: Address) -> DatasetView:
        hit = self._datasets.get(address)
        if hit is None:
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"Unknown model dataset {address}.")
        return hit[1].view

    def metric(self, address: Address) -> MetricView:
        _, spec = self.metric_spec(address)
        assert spec.view is not None
        return spec.view

    def dimensions_for(self, metric: Address) -> Sequence[str]:
        model, spec = self.metric_spec(metric)
        common: set[str] | None = None
        for base, _ in simple_inputs(model, spec.name):
            reach = model.reachable(base)
            common = reach if common is None else common & reach
        out: list[str] = []
        for ds_name in sorted(common or ()):
            for f in model.datasets[ds_name].fields.values():
                if not f.hidden:
                    out.append(f"{ds_name}.{f.name}")
        return out

    # ------------------------------------------------------------------ for the compiler

    def model_specs(self) -> Sequence[ModelSpec]:
        return list(self._models.values())

    def metric_specs(self) -> list[tuple[ModelSpec, MetricSpec]]:
        return list(self._metrics.values())

    def metric_spec(self, address: Address) -> tuple[ModelSpec, MetricSpec]:
        hit = self._metrics.get(address)
        if hit is None:
            raise WardedError(ErrorCode.UNKNOWN_METRIC, f"Unknown metric {address}.")
        return hit


def simple_inputs(model: ModelSpec, metric: str) -> list[tuple[str, str]]:
    """``(base dataset, simple metric)`` pairs a metric expands to, in first-use order."""
    out: list[tuple[str, str]] = []

    def walk(name: str) -> None:
        m = model.metrics[name]
        if m.type == "simple":
            assert m.measure is not None
            pair = (m.measure[0], name)
            if pair not in out:
                out.append(pair)
        else:
            for dep in metric_inputs(m):
                walk(dep)

    walk(metric)
    return out


def metric_inputs(m: MetricSpec) -> list[str]:
    """Metrics a ratio or derived metric reads directly."""
    if m.type == "ratio":
        return [x for x in (m.numerator, m.denominator) if x is not None]
    if m.type == "derived" and m.expression is not None:
        seen: list[str] = []
        for col in m.expression.find_all(exp.Column):
            if col.name not in seen:
                seen.append(col.name)
        return seen
    return []


def _dataset_relation(model: ModelSpec, ds: DatasetSpec) -> Relation:
    cols = tuple(
        ColumnInfo(f.name, f.data_type, description=f.description)
        for f in ds.fields.values()
        if not f.hidden
    )
    return Relation(
        address=ds.address,
        kind=RelationKind.MODEL,
        columns=cols,
        description=ds.view.description,
        owner=model.info.owner,
        extra={
            "physical": str(ds.physical.address),
            "primary_key": list(ds.view.primary_key),
            "measures": [m.name for m in ds.view.measures],
        },
    )


def _metric_relation(model: ModelSpec, m: MetricSpec) -> Relation:
    view = m.view
    assert view is not None
    return Relation(
        address=m.address,
        kind=RelationKind.METRIC,
        columns=(ColumnInfo(m.name, m.data_type, description=view.description),),
        description=view.description,
        owner=model.info.owner,
        extra={
            "type": m.type,
            "expression": view.expression,
            "inputs": list(view.inputs),
            "datasets": [str(a) for a in view.datasets],
            "time_dimension": view.time_dimension,
        },
    )


# =========================================================================== building


def build_registry(
    models: Sequence[LoadedModel], *, physical: Callable[[Address], Relation | None]
) -> SemanticRegistry:
    """Validate every model against the physical catalog and index it."""
    problems = _Problems()
    specs = [_ModelBuilder(lm.path, lm.model, physical, problems).build() for lm in models]
    problems.raise_if_any()
    return SemanticRegistryImpl([s for s in specs if s is not None])


class _ModelBuilder:
    def __init__(
        self,
        path: Path,
        model: SemanticModelFile,
        physical: Callable[[Address], Relation | None],
        problems: _Problems,
    ) -> None:
        self.path = path
        self.model = model
        self.physical = physical
        self.problems = problems
        self.base = NamespacePath((SEMANTIC_SOURCE, model.domain, model.name))
        self.start = len(problems.items)

    def err(self, loc: str, msg: str) -> None:
        self.problems.add(self.path, loc, msg)

    def has_failed(self) -> bool:
        return len(self.problems.items) > self.start

    def address(self, name: str) -> Address:
        return self.base.child(name).to_address()

    # ------------------------------------------------------------------ entry

    def build(self) -> ModelSpec | None:
        m = self.model
        info = _info(self.base, m)
        fields: dict[str, dict[str, FieldSpec]] = {}
        phys: dict[str, Relation] = {}
        for i, ds in enumerate(m.datasets):
            rel = self._physical(ds, f"datasets.{i}.source")
            if rel is None:
                continue
            phys[ds.name] = rel
            fields[ds.name] = self._fields(ds, rel, f"datasets.{i}")
        if self.has_failed():
            return None
        edges = self._edges(fields)
        if self.has_failed():
            return None
        # The join graph without measures, for reachability checks.
        skeleton = ModelSpec(
            name=m.name,
            domain=m.domain,
            datasets={n: _bare_dataset(n, self.address(n), phys[n], fields[n]) for n in fields},
            metrics={},
            edges=edges,
            info=info,
        )
        measures = {
            ds.name: self._measures(skeleton, ds, f"datasets.{i}")
            for i, ds in enumerate(m.datasets)
        }
        dtd = {
            ds.name: self._time_ref(
                skeleton, ds.default_time_dimension, ds.name, f"datasets.{i}.default_time_dimension"
            )
            for i, ds in enumerate(m.datasets)
        }
        if self.has_failed():
            return None
        datasets = {
            ds.name: self._dataset_spec(
                ds, phys[ds.name], fields[ds.name], measures[ds.name], dtd[ds.name], edges
            )
            for ds in m.datasets
        }
        with_measures = ModelSpec(
            name=m.name, domain=m.domain, datasets=datasets, metrics={}, edges=edges, info=info
        )
        metrics = self._metrics(with_measures)
        if self.has_failed():
            return None
        return ModelSpec(
            name=m.name, domain=m.domain, datasets=datasets, metrics=metrics, edges=edges, info=info
        )

    # ------------------------------------------------------------------ datasets

    def _physical(self, ds: DatasetDef, loc: str) -> Relation | None:
        src = ds.source
        try:
            if isinstance(src, str):
                addr = Address.parse(src)
            else:
                if len(src.identifier) != 4:
                    raise ValueError("identifier needs four parts: source, catalog, schema, name")
                addr = Address(*src.identifier)
        except ValueError as exc:
            self.err(loc, f"invalid source: {exc}")
            return None
        if addr.is_semantic:
            self.err(loc, "a dataset must read a physical relation, not a semantic object")
            return None
        rel = self.physical(addr)
        if rel is None or not rel.is_physical:
            self.err(loc, f"physical relation {addr} is not in the catalog (or not exposed)")
            return None
        return rel

    def _fields(self, ds: DatasetDef, rel: Relation, loc: str) -> dict[str, FieldSpec]:
        out: dict[str, FieldSpec] = {}
        defs: list[FieldDef] = list(ds.fields) or [FieldDef(name=c.name) for c in rel.columns]
        for j, fd in enumerate(defs):
            floc = f"{loc}.fields.{j}"
            if fd.name in out:
                self.err(floc, f"duplicate field {fd.name!r}")
                continue
            spec = self._field(fd, rel, floc)
            if spec is not None:
                out[fd.name] = spec
        return out

    def _field(self, fd: FieldDef, rel: Relation, loc: str) -> FieldSpec | None:
        col_type: DataType | None = None
        tree: exp.Expr
        if fd.expression is None:
            col = _column(rel, fd.name)
            if col is None:
                self.err(loc, f"column {fd.name!r} does not exist on {rel.address}")
                return None
            tree = exp.column(col.name)
            col_type = col.data_type
        else:
            sql = _expression_sql(fd.expression)
            if sql is None:
                self.err(f"{loc}.expression", f"no {CANONICAL_DIALECT} expression")
                return None
            try:
                tree = parse_canonical(sql)
            except (ParseError, ValueError) as exc:
                self.err(f"{loc}.expression", f"does not parse: {exc}")
                return None
            for c in tree.find_all(exp.Column):
                if c.table or _column(rel, c.name) is None:
                    self.err(f"{loc}.expression", f"unknown column {c.sql()!r} on {rel.address}")
                    return None
            if aggregates_in(tree):
                self.err(f"{loc}.expression", "a field cannot aggregate; use a measure")
                return None
            tree = tree.transform(lambda n: _real_name(n, rel))
            if isinstance(tree, exp.Column):
                found = _column(rel, tree.name)
                col_type = found.data_type if found else None
        dtype = fd.datatype or col_type or DataType.OPAQUE
        is_time = dtype.is_time
        grains: tuple[TimeGrain, ...] = ()
        if fd.dimension is not None:
            if fd.dimension.is_time is not None:
                is_time = fd.dimension.is_time
            if fd.dimension.time_grains is not None:
                grains = tuple(fd.dimension.time_grains)
                if not is_time:
                    self.err(f"{loc}.dimension.time_grains", "time_grains on a non-time field")
        if is_time and not grains:
            grains = _ALL_GRAINS
        if (
            dtype in _CAST_TYPE
            and isinstance(tree, exp.Column)
            and (col_type is None or not col_type.is_time)
        ):
            tree = exp.Cast(this=tree, to=exp.DataType.build(_CAST_TYPE[dtype]))
        synonyms, _ = _ctx(fd.ai_context)
        return FieldSpec(
            name=fd.name,
            data_type=dtype,
            expr=tree,
            hidden=bool(fd.extended_metadata and fd.extended_metadata.hidden),
            is_time=is_time,
            time_grains=grains if is_time else (),
            description=fd.description,
            synonyms=synonyms,
            label=fd.label or fd.display_name,
        )

    def _edges(self, fields: dict[str, dict[str, FieldSpec]]) -> tuple[EdgeSpec, ...]:
        out: list[EdgeSpec] = []
        names: set[str] = set()
        for i, r in enumerate(self.model.relationships):
            loc = f"relationships.{i}"
            if r.name in names:
                self.err(f"{loc}.name", f"duplicate relationship {r.name!r}")
            names.add(r.name)
            ok = True
            for side, ds, cols in (
                ("from_columns", r.from_, r.from_columns),
                ("to_columns", r.to, r.to_columns),
            ):
                for c in cols:
                    if c not in fields[ds]:
                        self.err(f"{loc}.{side}", f"{ds!r} has no field {c!r}")
                        ok = False
            if ok:
                out.append(
                    EdgeSpec(
                        r.name,
                        r.from_,
                        r.to,
                        tuple(r.from_columns),
                        tuple(r.to_columns),
                        r.cardinality,
                    )
                )
        return tuple(out)

    def _measures(self, skel: ModelSpec, ds: DatasetDef, loc: str) -> dict[str, MeasureSpec]:
        out: dict[str, MeasureSpec] = {}
        items: list[tuple[str, int, MeasureDef]] = [
            ("measures", j, x) for j, x in enumerate(ds.measures)
        ]
        items += [("metrics", j, x) for j, x in enumerate(ds.metrics)]
        reach = skel.reachable(ds.name)
        for key, j, md in items:
            mloc = f"{loc}.{key}.{j}"
            if md.name in out:
                self.err(f"{mloc}.name", f"duplicate measure {md.name!r} in {ds.name!r}")
                continue
            sql = _expression_sql(md.expression)
            if sql is None:
                self.err(f"{mloc}.expression", f"no {CANONICAL_DIALECT} expression")
                continue
            try:
                tree = parse_canonical(sql)
            except (ParseError, ValueError) as exc:
                self.err(f"{mloc}.expression", f"does not parse: {exc}")
                continue
            aggs = aggregates_in(tree)
            if not aggs:
                self.err(f"{mloc}.expression", "a measure must aggregate (SUM, COUNT, ...)")
                continue
            if any(_outside_aggregate(c) for c in tree.find_all(exp.Column)):
                self.err(f"{mloc}.expression", "every column must sit inside an aggregate")
                continue
            if not self._refs_ok(skel, tree, ds.name, reach, f"{mloc}.expression"):
                continue
            inferred = all(
                isinstance(a, exp.Sum)
                or (isinstance(a, exp.Count) and not isinstance(a.this, exp.Distinct))
                for a in aggs
            )
            additive = md.additive if md.additive is not None else inferred
            out[md.name] = MeasureSpec(md.name, tree, additive, md.description)
        return out

    def _refs_ok(
        self, skel: ModelSpec, tree: exp.Expr, home: str, reach: set[str], loc: str
    ) -> bool:
        ok = True
        for ds, name in field_refs(tree, home):
            if ds not in skel.datasets:
                self.err(loc, f"unknown dataset in reference {name!r}")
                ok = False
            elif skel.lookup_field(ds, name) is None:
                self.err(loc, f"{ds!r} has no field {name!r}")
                ok = False
            elif ds not in reach:
                self.err(loc, f"{ds!r} is not reachable many-to-one from {home!r}")
                ok = False
        return ok

    def _time_ref(self, skel: ModelSpec, ref: str | None, home: str, loc: str) -> str | None:
        if ref is None:
            return None
        parts = ref.split(".")
        if len(parts) == 1:
            ds, name = home, parts[0]
        elif len(parts) == 2:
            ds, name = parts[0], parts[1]
        else:
            self.err(loc, f"expected 'field' or 'dataset.field', got {ref!r}")
            return None
        spec = skel.lookup_field(ds, name)
        if spec is None:
            self.err(loc, f"unknown field {ds}.{name}")
            return None
        if not spec.is_time:
            self.err(loc, f"{ds}.{name} is not a time field")
            return None
        if ds not in skel.reachable(home):
            self.err(loc, f"{ds!r} is not reachable many-to-one from {home!r}")
            return None
        return f"{ds}.{name}"

    def _dataset_spec(
        self,
        ds: DatasetDef,
        rel: Relation,
        fields: dict[str, FieldSpec],
        measures: dict[str, MeasureSpec],
        dtd: str | None,
        edges: tuple[EdgeSpec, ...],
    ) -> DatasetSpec:
        synonyms, instructions = _ctx(ds.ai_context)
        addr = self.address(ds.name)
        d = CANONICAL_DIALECT
        view = DatasetView(
            address=addr,
            physical=rel.address,
            description=ds.description,
            primary_key=tuple(ds.primary_key),
            fields=tuple(
                FieldView(
                    name=f.name,
                    data_type=f.data_type,
                    expression_sql=f.expr.sql(dialect=d),
                    description=f.description,
                    is_time=f.is_time,
                    time_grains=f.time_grains,
                    hidden=f.hidden,
                    synonyms=f.synonyms,
                )
                for f in fields.values()
            ),
            measures=tuple(
                MeasureView(m.name, m.expr.sql(dialect=d), m.additive, m.description)
                for m in measures.values()
            ),
            relationships=tuple(
                RelationshipView(e.name, e.from_ds, e.to_ds, e.from_cols, e.to_cols, e.cardinality)
                for e in edges
                if e.from_ds == ds.name
            ),
            default_time_dimension=dtd,
            synonyms=synonyms,
            instructions=instructions,
        )
        return DatasetSpec(ds.name, addr, rel, fields, measures, dtd, view)

    # ------------------------------------------------------------------ metrics

    def _metrics(self, model: ModelSpec) -> dict[str, MetricSpec]:
        defs = {md.name: (i, md) for i, md in enumerate(self.model.metrics)}
        partial: dict[str, MetricSpec] = {}
        for name, (i, md) in defs.items():
            spec = self._metric(model, md, f"metrics.{i}", set(defs))
            if spec is not None:
                partial[name] = spec
        if self.has_failed():
            return {}
        state: dict[str, int] = {}

        def visit(n: str, trail: list[str]) -> bool:
            if state.get(n) == 2:
                return True
            if state.get(n) == 1:
                self.err(f"metrics.{defs[n][0]}", f"metric cycle: {' -> '.join([*trail, n])}")
                return False
            state[n] = 1
            ok = all(visit(d, [*trail, n]) for d in metric_inputs(partial[n]))
            state[n] = 2
            return ok

        if not all(visit(n, []) for n in partial):
            return {}
        scratch = ModelSpec(
            name=model.name,
            domain=model.domain,
            datasets=model.datasets,
            metrics=partial,
            edges=model.edges,
            info=model.info,
        )
        out: dict[str, MetricSpec] = {}
        for name, spec in partial.items():
            i, md = defs[name]
            view = self._metric_view(scratch, spec, md, f"metrics.{i}")
            out[name] = MetricSpec(
                name=spec.name,
                address=spec.address,
                type=spec.type,
                data_type=spec.data_type,
                measure=spec.measure,
                filter=spec.filter,
                numerator=spec.numerator,
                denominator=spec.denominator,
                expression=spec.expression,
                view=view,
            )
        return out

    def _metric(
        self, model: ModelSpec, md: MetricDef, loc: str, names: set[str]
    ) -> MetricSpec | None:
        t = md.resolved_type
        addr = self.address(md.name)
        if t == "simple":
            return self._simple(model, md, loc, addr)
        if t == "ratio":
            assert md.numerator is not None
            assert md.denominator is not None
            ok = True
            for key, ref in (("numerator", md.numerator), ("denominator", md.denominator)):
                if ref not in names:
                    self.err(f"{loc}.{key}", f"unknown metric {ref!r}")
                    ok = False
            if not ok:
                return None
            return MetricSpec(
                md.name,
                addr,
                "ratio",
                md.datatype or DataType.FLOAT,
                numerator=md.numerator,
                denominator=md.denominator,
            )
        assert md.expression is not None
        sql = _expression_sql(md.expression)
        if sql is None:
            self.err(f"{loc}.expression", f"no {CANONICAL_DIALECT} expression")
            return None
        try:
            tree = parse_canonical(sql)
        except (ParseError, ValueError) as exc:
            self.err(f"{loc}.expression", f"does not parse: {exc}")
            return None
        if aggregates_in(tree):
            self.err(f"{loc}.expression", "a derived metric combines metrics; it cannot aggregate")
            return None
        for c in tree.find_all(exp.Column):
            if c.table or c.name not in names:
                self.err(f"{loc}.expression", f"unknown metric {c.sql()!r}")
                return None
        return MetricSpec(
            md.name, addr, "derived", md.datatype or DataType.DECIMAL, expression=tree
        )

    def _simple(
        self, model: ModelSpec, md: MetricDef, loc: str, addr: Address
    ) -> MetricSpec | None:
        assert md.measure is not None
        parts = md.measure.split(".")
        if len(parts) != 2 or parts[0] not in model.datasets:
            self.err(f"{loc}.measure", f"expected 'dataset.measure', got {md.measure!r}")
            return None
        ds_name, measure = parts
        mspec = model.datasets[ds_name].measures.get(measure)
        if mspec is None:
            self.err(f"{loc}.measure", f"{ds_name!r} has no measure {measure!r}")
            return None
        filt: exp.Expr | None = None
        if md.filter is not None:
            try:
                filt = parse_canonical(md.filter)
            except (ParseError, ValueError) as exc:
                self.err(f"{loc}.filter", f"does not parse: {exc}")
                return None
            if aggregates_in(filt):
                self.err(f"{loc}.filter", "a metric filter cannot aggregate")
                return None
            if not self._refs_ok(model, filt, ds_name, model.reachable(ds_name), f"{loc}.filter"):
                return None
        count_only = all(isinstance(a, exp.Count) for a in aggregates_in(mspec.expr))
        dtype = md.datatype or (DataType.INTEGER if count_only else DataType.DECIMAL)
        return MetricSpec(md.name, addr, "simple", dtype, measure=(ds_name, measure), filter=filt)

    def _metric_view(
        self, model: ModelSpec, spec: MetricSpec, md: MetricDef, loc: str
    ) -> MetricView:
        pairs = simple_inputs(model, spec.name)
        bases: list[Address] = []
        for b, _ in pairs:
            a = model.datasets[b].address
            if a not in bases:
                bases.append(a)
        time_dim: str | None
        if md.time_dimension is not None:
            time_dim = self._time_ref(
                model, md.time_dimension, pairs[0][0], f"{loc}.time_dimension"
            )
        else:
            dims = {model.datasets[b].default_time_dimension for b, _ in pairs}
            time_dim = dims.pop() if len(dims) == 1 else None
        synonyms, instructions = _ctx(md.ai_context)
        return MetricView(
            address=spec.address,
            type=spec.type,
            expression=_human(model, spec),
            datasets=tuple(bases),
            inputs=tuple(metric_inputs(spec)),
            time_dimension=time_dim,
            description=md.description,
            synonyms=synonyms,
            instructions=instructions,
        )


def _human(model: ModelSpec, m: MetricSpec) -> str:
    d = CANONICAL_DIALECT
    if m.type == "simple":
        assert m.measure is not None
        ds, name = m.measure
        text = model.datasets[ds].measures[name].expr.sql(dialect=d)
        if m.filter is not None:
            text += f" WHERE {m.filter.sql(dialect=d)}"
        return text
    if m.type == "ratio":
        return f"{m.numerator} / {m.denominator}"
    assert m.expression is not None
    return m.expression.sql(dialect=d)


def _info(path: NamespacePath, m: SemanticModelFile) -> ModelInfo:
    return ModelInfo(
        path=path,
        name=m.name,
        domain=m.domain,
        description=m.description,
        owner=m.owner,
        datasets=tuple(d.name for d in m.datasets),
        metrics=tuple(x.name for x in m.metrics),
    )


def _bare_dataset(
    name: str, addr: Address, rel: Relation, fields: dict[str, FieldSpec]
) -> DatasetSpec:
    view = DatasetView(addr, rel.address, None, (), (), (), ())
    return DatasetSpec(name, addr, rel, fields, {}, None, view)


def _column(rel: Relation, name: str) -> ColumnInfo | None:
    col = rel.column(name)
    if col is not None:
        return col
    hits = [c for c in rel.columns if c.name.lower() == name.lower()]
    return hits[0] if len(hits) == 1 else None


def _real_name(node: exp.Expr, rel: Relation) -> exp.Expr:
    if isinstance(node, exp.Column) and not node.table:
        col = _column(rel, node.name)
        if col is not None and col.name != node.name:
            return exp.column(col.name)
    return node


def _outside_aggregate(col: exp.Column) -> bool:
    node = col.parent
    while node is not None:
        if isinstance(node, exp.AggFunc):
            return False
        node = node.parent
    return True
