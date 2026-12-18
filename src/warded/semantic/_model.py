"""Validated, compiled form of one semantic model, shared by the registry and the compiler.

Expressions are kept as SQLGlot trees in the canonical dialect:

- a field expression references *physical* columns of its dataset's relation, unqualified;
- a measure expression references *fields*: unqualified for its own dataset, or
  ``dataset.field`` for a dataset reachable many-to-one;
- a simple metric filter references fields the same way (home: the measure's dataset);
- a derived metric expression references other metrics by name.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal

from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.ir import DatasetView, MetricView, ModelInfo
from warded.types import Address, Cardinality, DataType, Relation, TimeGrain

__all__ = [
    "DatasetSpec",
    "EdgeSpec",
    "FieldSpec",
    "JoinStep",
    "MeasureSpec",
    "MetricSpec",
    "ModelSpec",
    "aggregates_in",
    "field_refs",
]


@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    data_type: DataType
    expr: exp.Expr  # over physical columns, unqualified
    hidden: bool = False
    is_time: bool = False
    time_grains: tuple[TimeGrain, ...] = ()
    description: str | None = None
    synonyms: tuple[str, ...] = ()
    label: str | None = None


@dataclass(frozen=True, slots=True)
class MeasureSpec:
    name: str
    expr: exp.Expr  # aggregate over fields
    additive: bool
    description: str | None = None


@dataclass(frozen=True, slots=True)
class EdgeSpec:
    name: str
    from_ds: str
    to_ds: str
    from_cols: tuple[str, ...]
    to_cols: tuple[str, ...]
    cardinality: Cardinality


@dataclass(frozen=True, slots=True)
class JoinStep:
    """Join ``target`` onto the already joined ``source`` with ``source.cols = target.cols``."""

    source: str
    target: str
    source_cols: tuple[str, ...]
    target_cols: tuple[str, ...]
    edge: str


@dataclass(frozen=True)
class DatasetSpec:
    name: str
    address: Address
    physical: Relation
    fields: Mapping[str, FieldSpec]
    measures: Mapping[str, MeasureSpec]
    default_time_dimension: str | None  # "dataset.field"
    view: DatasetView


@dataclass(frozen=True)
class MetricSpec:
    name: str
    address: Address
    type: Literal["simple", "ratio", "derived"]
    data_type: DataType
    measure: tuple[str, str] | None = None  # (dataset, measure) for simple metrics
    filter: exp.Expr | None = None  # simple metrics, over fields (home: measure dataset)
    numerator: str | None = None
    denominator: str | None = None
    expression: exp.Expr | None = None  # derived: over metric names
    view: MetricView | None = None


@dataclass(frozen=True)
class ModelSpec:
    name: str
    domain: str
    datasets: Mapping[str, DatasetSpec]
    metrics: Mapping[str, MetricSpec]
    edges: tuple[EdgeSpec, ...]
    info: ModelInfo
    _adjacency: dict[str, list[tuple[str, JoinStep, bool]]] = field(
        default_factory=dict, compare=False, repr=False
    )

    def __post_init__(self) -> None:
        adj: dict[str, list[tuple[str, JoinStep, bool]]] = {n: [] for n in self.datasets}
        for e in self.edges:
            fwd_safe = e.cardinality in (Cardinality.MANY_TO_ONE, Cardinality.ONE_TO_ONE)
            back_safe = e.cardinality in (Cardinality.ONE_TO_MANY, Cardinality.ONE_TO_ONE)
            adj.setdefault(e.from_ds, []).append(
                (e.to_ds, JoinStep(e.from_ds, e.to_ds, e.from_cols, e.to_cols, e.name), fwd_safe)
            )
            adj.setdefault(e.to_ds, []).append(
                (e.from_ds, JoinStep(e.to_ds, e.from_ds, e.to_cols, e.from_cols, e.name), back_safe)
            )
        self._adjacency.update(adj)

    # ------------------------------------------------------------------ graph

    def reachable(self, base: str, *, safe_only: bool = True) -> set[str]:
        seen = {base}
        queue = deque([base])
        while queue:
            node = queue.popleft()
            for target, _step, safe in self._adjacency.get(node, []):
                if (safe or not safe_only) and target not in seen:
                    seen.add(target)
                    queue.append(target)
        return seen

    def join_plan(self, base: str, needed: Iterable[str]) -> list[JoinStep]:
        """Join steps (in BFS order) that connect ``base`` to every needed dataset along
        many-to-one / one-to-one edges. Raises FANOUT_RISK, NO_JOIN_PATH or
        AMBIGUOUS_JOIN_PATH."""
        depth: dict[str, int] = {base: 0}
        count: dict[str, int] = {base: 1}
        parent: dict[str, JoinStep] = {}
        order: list[str] = [base]
        queue = deque([base])
        while queue:
            node = queue.popleft()
            for target, step, safe in self._adjacency.get(node, []):
                if not safe:
                    continue
                if target not in depth:
                    depth[target] = depth[node] + 1
                    count[target] = count[node]
                    parent[target] = step
                    order.append(target)
                    queue.append(target)
                elif depth[target] == depth[node] + 1:
                    count[target] += count[node]
        wanted = set(needed) - {base}
        for ds in sorted(wanted):
            if ds not in depth:
                if ds in self.reachable(base, safe_only=False):
                    raise WardedError(
                        ErrorCode.FANOUT_RISK,
                        f"Reaching {ds!r} from {base!r} needs a one-to-many join.",
                        details={"base": base, "dataset": ds},
                    )
                raise WardedError(
                    ErrorCode.NO_JOIN_PATH,
                    f"No join path from {base!r} to {ds!r}.",
                    details={"base": base, "dataset": ds},
                )
            if count[ds] > 1:
                raise WardedError(
                    ErrorCode.AMBIGUOUS_JOIN_PATH,
                    f"Two equally short join paths lead from {base!r} to {ds!r}.",
                    details={"base": base, "dataset": ds},
                )
        keep: set[str] = set()
        for ds in wanted:
            node = ds
            while node != base and node not in keep:
                keep.add(node)
                node = parent[node].source
        return [parent[ds] for ds in order if ds in keep]

    # ------------------------------------------------------------------ expressions

    def lookup_field(self, dataset: str, name: str) -> FieldSpec | None:
        ds = self.datasets.get(dataset)
        return ds.fields.get(name) if ds else None

    def expand(self, expr: exp.Expr, home: str, alias_of: Callable[[str], str]) -> exp.Expr:
        """Replace field references by their physical expressions, qualified with the
        alias of each dataset's scan. References must already be validated."""

        def _sub(node: exp.Expr) -> exp.Expr:
            if isinstance(node, exp.Column):
                ds = node.table or home
                spec = self.lookup_field(ds, node.name)
                if spec is None:
                    raise WardedError(
                        ErrorCode.INTERNAL_ERROR, f"unvalidated field {ds}.{node.name}"
                    )
                return qualify_physical(spec.expr, alias_of(ds))
            return node

        return expr.copy().transform(_sub, copy=False)


def qualify_physical(expr: exp.Expr, alias: str) -> exp.Expr:
    """Copy of a field expression with every physical column qualified by ``alias``."""

    def _q(node: exp.Expr) -> exp.Expr:
        if isinstance(node, exp.Column) and not node.table:
            return exp.Column(
                this=exp.to_identifier(node.name, quoted=True),
                table=exp.to_identifier(alias, quoted=True),
            )
        return node

    return expr.copy().transform(_q, copy=False)


def field_refs(expr: exp.Expr, home: str) -> list[tuple[str, str]]:
    """``(dataset, field)`` for every column reference (unqualified -> ``home``)."""
    out: list[tuple[str, str]] = []
    for col in expr.find_all(exp.Column):
        if col.args.get("db") or col.args.get("catalog"):
            out.append(("", col.sql()))  # never a valid reference
            continue
        out.append((col.table or home, col.name))
    return out


def aggregates_in(expr: exp.Expr) -> list[exp.AggFunc]:
    return list(expr.find_all(exp.AggFunc))
