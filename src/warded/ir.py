"""Intermediate representation passed between pipeline stages.

FROZEN CONTRACT. The pipeline (docs/DESIGN.md section 4) is::

    guard -> bind -> govern (authorize + rewrite) -> plan -> render -> execute -> shape -> audit
             BoundQuery  GovernedQuery                 Plan             RawResult  QueryResult

Two structural rules make the single enforcement point hard to bypass:

1. **Bound ASTs never contain backend table names.** The binder (or the semantic
   compiler) replaces every physical table reference with a *scan reference*: a table
   named ``__warded_<scan_id>`` that exists in no database. Only the policy engine
   builds the governed ``SELECT ... FROM <backend table> WHERE <row rule>`` for each
   scan. If a later stage forgot to inline a governed scan, the backend would fail on
   an unknown table instead of reading ungoverned data.
2. **Governed queries are sealed.** ``govern`` seals its output with a per-process HMAC
   over the governed SQL; the planner calls ``verify_seal`` before splitting, so any
   mutation between governance and planning fails closed.

ASTs are mutable SQLGlot trees. A stage must copy an AST it did not create before
changing it.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Final, Literal

from pydantic import JsonValue
from sqlglot import exp

from warded.errors import ErrorCode, WardedError
from warded.types import (
    Address,
    Cardinality,
    ColumnInfo,
    DataType,
    MaskKind,
    NamespacePath,
    Privilege,
    QueryMode,
    RelationKind,
    TimeGrain,
)

__all__ = [
    "SCAN_TABLE_PREFIX",
    "BoundQuery",
    "CursorPayload",
    "DatasetView",
    "FetchResult",
    "FieldView",
    "Fragment",
    "FragmentStats",
    "GovernanceSeal",
    "GovernedQuery",
    "GovernedScan",
    "IntrospectionScope",
    "MaskApplied",
    "MeasureView",
    "MetricView",
    "ModelInfo",
    "OutputColumn",
    "PageSpec",
    "Plan",
    "RawColumn",
    "RawResult",
    "RelationshipView",
    "RequestedObject",
    "RowRuleApplied",
    "ScanPolicy",
    "ScanRef",
    "SemanticLeg",
    "SemanticTrace",
    "SnapshotColumn",
    "SnapshotRelation",
    "SourceSnapshot",
    "inline_scans",
    "iter_scan_refs",
    "make_scan_ref",
    "scan_table_name",
    "seal_governed",
    "verify_seal",
]

SCAN_TABLE_PREFIX: Final = "__warded_"
"""Prefix of synthetic scan-reference table names. Callers may never use it."""


# =========================================================================== scan references


def scan_table_name(scan_id: str) -> str:
    """Synthetic table name for a scan id, e.g. ``s1`` -> ``__warded_s1``."""
    return f"{SCAN_TABLE_PREFIX}{scan_id}"


def make_scan_ref(scan_id: str, alias: str) -> exp.Table:
    """Build the table node a bound AST uses in place of a physical table."""
    return exp.Table(
        this=exp.to_identifier(scan_table_name(scan_id)),
        alias=exp.TableAlias(this=exp.to_identifier(alias, quoted=True)),
    )


def iter_scan_refs(ast: exp.Expr) -> Iterator[tuple[str, exp.Table]]:
    """Yield ``(scan_id, table_node)`` for every scan reference in ``ast``."""
    for table in ast.find_all(exp.Table):
        name = table.name
        if (
            name.startswith(SCAN_TABLE_PREFIX)
            and not table.args.get("db")
            and not table.args.get("catalog")
        ):
            yield name[len(SCAN_TABLE_PREFIX) :], table


_SCAN_REF_ARGS: Final = frozenset({"this", "alias"})


def inline_scans(ast: exp.Expr, scans: Mapping[str, GovernedScan]) -> exp.Expr:
    """Return a copy of ``ast`` with every scan reference replaced by its governed scan,
    as ``(<governed select>) AS <alias>``. Raises INTERNAL_ERROR for a scan reference
    with no governed scan: an ungoverned read is never possible. Also raises
    INTERNAL_ERROR for a scan reference carrying table-level clauses (column alias
    lists, PIVOT, TABLESAMPLE, joins, hints) instead of dropping them silently; the
    binder refuses those constructs with UNSUPPORTED_SQL before this point."""
    tree = ast.copy()
    for scan_id, table in list(iter_scan_refs(tree)):
        governed = scans.get(scan_id)
        if governed is None:
            raise WardedError(ErrorCode.INTERNAL_ERROR, f"scan {scan_id} has no governed select")
        extra = sorted(
            key
            for key, value in table.args.items()
            if key not in _SCAN_REF_ARGS and value not in (None, [], False)
        )
        alias_node = table.args.get("alias")
        if isinstance(alias_node, exp.TableAlias) and alias_node.columns:
            extra.append("alias columns")
        if extra:
            raise WardedError(
                ErrorCode.INTERNAL_ERROR,
                f"scan {scan_id} carries table clauses inlining would drop: {', '.join(extra)}",
            )
        alias = table.alias or scan_table_name(scan_id)
        table.replace(governed.select.copy().subquery(alias=exp.to_identifier(alias, quoted=True)))
    return tree


# =========================================================================== binding


@dataclass(frozen=True, slots=True)
class ScanRef:
    """One read of one physical relation inside a bound query."""

    scan_id: str  # "s1", "s2", ... unique within the query
    address: Address  # the physical relation (never semantic)
    alias: str  # name the query uses for this scan's columns
    written_name: str = ""  # as the caller wrote it (errors, audit); "" for semantic scans
    leg_id: str | None = None  # semantic leg this scan belongs to


@dataclass(frozen=True, slots=True)
class RequestedObject:
    """An object the caller named. Admission checks each one (``privilege`` on ``address``).

    SQL mode: the physical relations in the SQL, with the columns referenced on each.
    Semantic mode: the metrics, and the datasets whose fields were used as dimensions or
    filters (``columns`` holds those field names).
    """

    address: Address
    kind: RelationKind
    privilege: Privilege = Privilege.QUERY
    columns: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True)
class SemanticLeg:
    """A group of metrics that share a base dataset and aggregate together."""

    leg_id: str
    metrics: tuple[str, ...]
    base_dataset: Address
    sources: frozenset[str]


@dataclass(frozen=True, slots=True)
class SemanticTrace:
    """What a semantic query asked for, kept for explain, audit and annotations."""

    model: NamespacePath  # semantic.<domain>.<model>
    metrics: tuple[Address, ...]
    dimensions: tuple[str, ...]
    time_grain: TimeGrain | None
    legs: tuple[SemanticLeg, ...]


@dataclass(frozen=True)
class BoundQuery:
    """Output of the binder or the semantic compiler: every name resolved, every physical
    table replaced by a scan reference. Nothing is authorized yet.

    ``dialect`` is the dialect ``ast`` was parsed in or built for: the pinned source's
    native dialect, or ``duckdb`` (canonical) for cross-source SQL and semantic queries.
    """

    mode: QueryMode
    ast: exp.Query
    dialect: str
    scans: Mapping[str, ScanRef]
    requested: tuple[RequestedObject, ...]
    pinned_source: str | None = None
    semantic: SemanticTrace | None = None
    output_names: tuple[str, ...] = ()
    has_order_by: bool = False
    user_limit: int | None = None
    input_sql: str | None = None  # SQL regenerated from the parse (explain, audit)

    @property
    def sources(self) -> frozenset[str]:
        return frozenset(s.address.source for s in self.scans.values())


# =========================================================================== governance


@dataclass(frozen=True, slots=True)
class MaskApplied:
    column: str
    kind: MaskKind
    rule: str  # mask rule name, for explain and annotations


@dataclass(frozen=True, slots=True)
class RowRuleApplied:
    name: str
    predicate_sql: str | None  # canonical SQL for explain/audit; None for allow_all
    restricts: bool  # False for allow_all


@dataclass(frozen=True)
class ScanPolicy:
    """Effective policy of one role on one physical relation for one access path.

    ``path="sql"`` applies the role's grant column rules (raw SQL); ``path="semantic"``
    skips them (the semantic grant decided admission) but keeps every data-level rule:
    masks, row rules and restricted tags apply on every path.
    """

    address: Address
    role: str
    path: Literal["sql", "semantic"]
    visible_columns: tuple[ColumnInfo, ...]  # readable; SELECT * expands to exactly these
    denied_columns: tuple[str, ...]  # discoverable but not readable -> COLUMN_DENIED
    hidden_column_count: int  # not discoverable (restricted tags) -> UNKNOWN_COLUMN
    masks: Mapping[str, MaskApplied]
    row_predicate: exp.Expr | None  # over backend column names; None means all rows
    row_rules: tuple[RowRuleApplied, ...] = ()

    @property
    def filtered(self) -> bool:
        return any(r.restricts for r in self.row_rules)


@dataclass(frozen=True)
class GovernedScan:
    """``SELECT <visible columns, masked> FROM <backend table> [WHERE <row predicate>]``."""

    scan_id: str
    address: Address
    source: str
    select: exp.Select
    policy: ScanPolicy


@dataclass(frozen=True, slots=True)
class OutputColumn:
    name: str
    data_type: DataType
    masked: bool = False
    lineage: tuple[str, ...] = ()  # input column refs, "source.catalog.schema.relation.column"
    transform: Literal["direct", "expression", "aggregate", "window"] = "direct"


@dataclass(frozen=True, slots=True)
class GovernanceSeal:
    digest: str


@dataclass(frozen=True)
class GovernedQuery:
    """Output of ``PolicyEngine.govern``: the only input the planner accepts.

    ``ast`` is qualified, with stars expanded over each scan's visible columns; scans are
    still scan references, and ``scans`` holds the governed select for each.
    """

    bound: BoundQuery
    ast: exp.Query
    scans: Mapping[str, GovernedScan]
    output: tuple[OutputColumn, ...]
    seal: GovernanceSeal

    @property
    def sources(self) -> frozenset[str]:
        return frozenset(s.source for s in self.scans.values())


_SEAL_KEY: Final = secrets.token_bytes(32)


def _fingerprint(ast: exp.Expr, scans: Mapping[str, GovernedScan]) -> bytes:
    parts = [ast.sql(comments=False)]
    for scan_id in sorted(scans):
        scan = scans[scan_id]
        parts.append(f"{scan_id}|{scan.address}|{scan.select.sql(comments=False)}")
    return "\n".join(parts).encode()


def seal_governed(ast: exp.Expr, scans: Mapping[str, GovernedScan]) -> GovernanceSeal:
    """Seal a governed query. Only ``warded.policy`` may call this (enforced by a test)."""
    mac = hmac.new(_SEAL_KEY, _fingerprint(ast, scans), hashlib.sha256)
    return GovernanceSeal(mac.hexdigest())


def verify_seal(governed: GovernedQuery) -> None:
    """Fail closed if the governed query changed after ``govern`` sealed it."""
    expected = seal_governed(governed.ast, governed.scans)
    if not hmac.compare_digest(expected.digest, governed.seal.digest):
        raise WardedError(ErrorCode.INTERNAL_ERROR, "governed query failed its seal check")


# =========================================================================== planning


@dataclass(frozen=True, slots=True)
class PageSpec:
    """Per-call paging and execution limits (the service narrows them by role)."""

    offset: int
    page_size: int
    max_rows: int  # no row past this position is ever returned
    user_limit: int | None = None
    statement_timeout_s: float | None = None  # per-call cap; None: the server default


@dataclass(frozen=True, slots=True)
class Fragment:
    """One statement for one source, regenerated from the governed AST."""

    fragment_id: str  # "f1", ...; also the table name of its rows in the federation engine
    source: str
    dialect: str
    sql: str
    row_cap: int  # the connector fetches at most row_cap + 1 rows to detect overflow
    scan_ids: tuple[str, ...]
    columns: tuple[str, ...] = ()
    final: bool = False  # True: these rows are the result page (single-source plan)


@dataclass(frozen=True)
class Plan:
    query_id: str
    governed: GovernedQuery
    fragments: tuple[Fragment, ...]
    remainder_sql: str | None  # DuckDB SQL over tables named by fragment_id
    page: PageSpec
    federated: bool
    output: tuple[OutputColumn, ...]
    warnings: tuple[str, ...] = ()


# =========================================================================== execution


@dataclass(frozen=True, slots=True)
class RawColumn:
    name: str
    native_type: str = ""


@dataclass(frozen=True)
class FetchResult:
    """What a connector returns: at most ``max_rows`` rows, plus whether more existed."""

    columns: tuple[RawColumn, ...]
    rows: list[tuple[object, ...]]
    overflow: bool
    elapsed_ms: float = 0.0


@dataclass(frozen=True, slots=True)
class FragmentStats:
    fragment_id: str
    source: str
    rows: int
    elapsed_ms: float
    cached: bool = False
    cache_age_s: float | None = None


@dataclass(frozen=True)
class RawResult:
    """Executor output: one page of rows, before JSON shaping."""

    columns: tuple[RawColumn, ...]
    rows: list[tuple[object, ...]]
    has_more: bool  # another row exists within max_rows
    truncated: bool  # rows exist beyond max_rows
    cached: bool = False
    cache_age_s: float | None = None
    stats: tuple[FragmentStats, ...] = ()


# =========================================================================== introspection


@dataclass(frozen=True, slots=True)
class IntrospectionScope:
    """What a connector should list; built from ``sources.yaml`` ``expose``."""

    schemas: tuple[str, ...] | None = None  # None: every non-system schema
    include: tuple[str, ...] = ("*",)  # fnmatch patterns on "schema.relation"
    exclude: tuple[str, ...] = ()
    views: bool = False
    max_relations: int = 5_000


@dataclass(frozen=True, slots=True)
class SnapshotColumn:
    name: str
    native_type: str
    data_type: DataType
    nullable: bool = True
    description: str | None = None


@dataclass(frozen=True, slots=True)
class SnapshotRelation:
    schema: str
    name: str
    kind: RelationKind  # TABLE or VIEW
    columns: tuple[SnapshotColumn, ...]
    native_catalog: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class SourceSnapshot:
    """A connector's view of its backend. ``native_catalog`` is the backend's own catalog
    name (e.g. the DuckDB database name), used to resolve native three-part names."""

    source: str
    relations: tuple[SnapshotRelation, ...]
    native_catalog: str | None = None
    default_schema: str | None = None
    truncated: bool = False  # max_relations was hit


# =========================================================================== semantic views


@dataclass(frozen=True, slots=True)
class FieldView:
    name: str
    data_type: DataType
    expression_sql: str  # canonical dialect
    description: str | None = None
    is_time: bool = False
    time_grains: tuple[TimeGrain, ...] = ()
    hidden: bool = False  # usable inside measures, never as a dimension
    synonyms: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MeasureView:
    name: str
    expression_sql: str  # aggregate SQL over the dataset's fields, canonical dialect
    additive: bool
    description: str | None = None


@dataclass(frozen=True, slots=True)
class RelationshipView:
    name: str
    from_dataset: str
    to_dataset: str
    from_columns: tuple[str, ...]
    to_columns: tuple[str, ...]
    cardinality: Cardinality


@dataclass(frozen=True)
class DatasetView:
    address: Address  # semantic.<domain>.<model>.<dataset>
    physical: Address  # the relation it reads
    description: str | None
    primary_key: tuple[str, ...]
    fields: tuple[FieldView, ...]
    measures: tuple[MeasureView, ...]
    relationships: tuple[RelationshipView, ...]  # outgoing
    default_time_dimension: str | None = None
    synonyms: tuple[str, ...] = ()
    instructions: str | None = None


@dataclass(frozen=True)
class MetricView:
    address: Address  # semantic.<domain>.<model>.<metric>
    type: Literal["simple", "ratio", "derived"]
    expression: str  # human-readable definition
    datasets: tuple[Address, ...]  # base datasets aggregated
    inputs: tuple[str, ...] = ()  # metrics used by ratio/derived metrics
    time_dimension: str | None = None  # "dataset.field"
    description: str | None = None
    synonyms: tuple[str, ...] = ()
    instructions: str | None = None


@dataclass(frozen=True)
class ModelInfo:
    path: NamespacePath  # semantic.<domain>.<model>
    name: str
    domain: str
    description: str | None
    owner: str | None
    datasets: tuple[str, ...]
    metrics: tuple[str, ...]


# =========================================================================== cursors


@dataclass(frozen=True)
class CursorPayload:
    """Everything needed to fetch the next page statelessly. Signed by the cursor codec."""

    tool: str
    request: dict[str, JsonValue]  # normalized request, without cursor and page fields
    offset: int
    page_size: int
    subject: str
    role: str
    config_version: str
    issued_at: float  # unix seconds
    extra: dict[str, JsonValue] = field(default_factory=dict)
