"""Protocols every component implements. FROZEN CONTRACT.

Each protocol names its owning work package (docs/BUILD-PLAN.md). Components depend
on these protocols, never on each other's concrete classes, so every package can be
built and tested in parallel against fakes.

Error rule for all implementations: raise ``warded.errors.WardedError`` for anything the
caller should see. Any other exception is an internal fault.

Threading rule: components are called from worker threads. Implementations must be
safe for concurrent calls, or hold their own locks.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Literal, Protocol, runtime_checkable

from warded.audit.events import AuditEvent
from warded.context import CallContext, Credentials, Principal
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    ExplainGrantsRequest,
    GrantExplanation,
    LintFinding,
    SearchHit,
    SemanticQuerySpec,
)
from warded.ir import (
    BoundQuery,
    CursorPayload,
    DatasetView,
    FetchResult,
    GovernedQuery,
    IntrospectionScope,
    MetricView,
    ModelInfo,
    PageSpec,
    Plan,
    RawResult,
    ScanPolicy,
    SourceSnapshot,
)
from warded.types import (
    Address,
    NamespacePath,
    NodeType,
    Privilege,
    Relation,
    RelationKind,
    SourceInfo,
    SourceStatus,
    SourceType,
)

__all__ = [
    "AuditSink",
    "Catalog",
    "Connector",
    "CursorCodec",
    "Executor",
    "FieldVisibility",
    "IdentityResolver",
    "NamespaceChild",
    "Planner",
    "PolicyEngine",
    "ResultCache",
    "SearchIndex",
    "SemanticCompiler",
    "SemanticRegistry",
    "SourceGate",
    "Visibility",
]

Visibility = Callable[[NamespacePath], bool]
"""True when the current caller may *discover* the node at this path. Every lookup that
can produce candidates or listings takes one, so hidden names never leak."""

FieldVisibility = Callable[[Address, str], bool]
"""True when the current caller may see field ``name`` of the model dataset at
``address`` (a field that reads a column restricted tags hide is not visible)."""

SourceGate = Callable[[str], bool]
"""True when the current caller may read this source with raw SQL (cross-source gate)."""


@dataclass(frozen=True, slots=True)
class NamespaceChild:
    name: str
    path: NamespacePath
    node_type: NodeType
    kind: RelationKind | None = None
    description: str | None = None
    source_type: SourceType | None = None
    status: SourceStatus | None = None


# --------------------------------------------------------------------------- WP-1 connectors


@runtime_checkable
class Connector(Protocol):
    """Talks to one backend. Sends exactly the SQL it receives; never parses or rewrites it.

    Implementations open read-only connections and enforce ``timeout_s`` with the
    backend's own mechanism plus a watchdog (docs/DESIGN.md section 9.4).
    """

    @property
    def name(self) -> str: ...

    @property
    def source_type(self) -> SourceType: ...

    @property
    def dialect(self) -> str:
        """SQLGlot dialect name of the backend."""
        ...

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        """List exposed relations and their columns. Bounded by ``scope.max_relations``."""
        ...

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        """Run one read-only statement and fetch at most ``max_rows`` rows (plus one probe
        row to set ``overflow``). Raises TIMEOUT, SOURCE_UNAVAILABLE, SOURCE_ERROR or
        RESULT_TOO_LARGE."""
        ...

    def ping(self) -> None: ...

    def close(self) -> None: ...


class Catalog(Protocol):
    """The namespace tree: physical relations from introspection plus semantic objects.
    Identity-agnostic; callers pass a ``Visibility`` to filter."""

    @property
    def version(self) -> str:
        """Changes whenever any source snapshot or the semantic registry changes."""
        ...

    def sources(self) -> Sequence[SourceInfo]: ...

    def source(self, name: str) -> SourceInfo:
        """Raises UNKNOWN_SOURCE."""
        ...

    def children(self, path: NamespacePath) -> Sequence[NamespaceChild]:
        """One level below ``path`` (root -> sources -> catalogs -> schemas -> relations),
        sorted by name. Raises UNKNOWN_SOURCE / UNKNOWN_RELATION for a missing path."""
        ...

    def get(self, address: Address) -> Relation:
        """Exact lookup. Raises UNKNOWN_RELATION."""
        ...

    def relations(self, *, source: str | None = None) -> Iterator[Relation]: ...

    def resolve(
        self,
        name: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind] | None = None,
        source: str | None = None,
    ) -> Relation:
        """Resolve a full address or a short dotted name (1-3 trailing parts) to exactly one
        visible relation. Exact match first, then case-insensitive. Raises
        UNKNOWN_RELATION or AMBIGUOUS_NAME with visible candidates only."""
        ...

    def resolve_native(self, source: str, parts: Sequence[str], *, dialect: str) -> Relation | None:
        """Resolve a backend-native table reference (``[catalog.][schema.]table``) inside one
        source, using the source's native catalog and default schema. ``None`` when nothing
        matches (caller raises).

        ``parts`` arrive normalized with the dialect's identifier rules, as SQLGlot's
        ``normalize_identifier`` returns them (unquoted parts folded, quoted parts kept):
        the caller holds the quoting. The catalog compares them exactly with catalogued
        names, or case-insensitively for case-insensitive dialects, and never folds them
        again (a quoted ``"ORDERS"`` on Postgres does not find ``orders``)."""
        ...


# --------------------------------------------------------------------------- WP-3 semantic


class SemanticRegistry(Protocol):
    """Validated semantic models, built from ``models/*.yaml``."""

    @property
    def version(self) -> str: ...

    def models(self) -> Sequence[ModelInfo]: ...

    def relations(self) -> Sequence[Relation]:
        """Datasets (kind MODEL) and metrics (kind METRIC) as namespace relations under
        ``semantic``. Dataset relations carry the dataset's fields as columns."""
        ...

    def dataset(self, address: Address) -> DatasetView:
        """Raises UNKNOWN_RELATION."""
        ...

    def metric(self, address: Address) -> MetricView:
        """Raises UNKNOWN_METRIC."""
        ...

    def dimensions_for(self, metric: Address) -> Sequence[str]:
        """Every ``dataset.field`` reachable from the metric's datasets along many-to-one or
        one-to-one paths, excluding hidden fields."""
        ...


class SemanticCompiler(Protocol):
    def compile(
        self,
        query: SemanticQuerySpec,
        *,
        visible: Visibility,
        fields: FieldVisibility | None = None,
    ) -> BoundQuery:
        """Compile a semantic query into a canonical (DuckDB dialect) bound query whose
        scans are the physical relations behind the datasets used. Raises UNKNOWN_METRIC,
        UNKNOWN_DIMENSION, AMBIGUOUS_NAME, INVALID_SEMANTIC_QUERY, INVALID_GRAIN,
        NO_JOIN_PATH, AMBIGUOUS_JOIN_PATH or FANOUT_RISK. Admission is not checked here.
        A field ``fields`` rejects resolves exactly like one that does not exist."""
        ...


class SearchIndex(Protocol):
    def search(
        self,
        query: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind | Literal["field"]] | None,
        limit: int,
    ) -> list[SearchHit]:
        """BM25 ranking over names, descriptions, synonyms and instructions. Hidden objects
        never appear. ``queryable`` in each hit is filled by the service."""
        ...


# --------------------------------------------------------------------------- WP-4 policy


class PolicyEngine(Protocol):
    """Grants, masks and row rules from ``policies.yaml``. ``govern`` is the single
    enforcement point: every query of every mode passes through it before planning."""

    @property
    def version(self) -> str: ...

    def active_role(self, principal: Principal, requested: str | None) -> str:
        """The role for this call. Raises ROLE_NOT_ASSIGNED (also when the principal has
        no roles at all)."""
        ...

    def can(self, ctx: CallContext, path: NamespacePath, privilege: Privilege) -> bool:
        """Most-specific grant decides; ``query`` implies ``discover``; ancestors of a
        discoverable node are discoverable."""
        ...

    def can_query_source(self, ctx: CallContext, source: str) -> bool:
        """True when some grant of the active role allows ``query`` on a physical relation
        in ``source``. Used as the raw-SQL source gate."""
        ...

    def scan_policy(
        self, ctx: CallContext, relation: Relation, *, path: Literal["sql", "semantic"]
    ) -> ScanPolicy:
        """Effective policy for one scan. Raises ROW_POLICY_MISSING or ATTRIBUTE_MISSING."""
        ...

    def hidden_columns(self, ctx: CallContext, relation: Relation) -> frozenset[str]:
        """Lower-cased columns of a physical relation that restricted tags hide from the
        active role. A hidden column behaves exactly like one that does not exist."""
        ...

    def hidden_fields(self, ctx: CallContext, dataset: Address) -> frozenset[str]:
        """Lower-cased fields of a model dataset that read a hidden column; they behave
        exactly like fields that do not exist."""
        ...

    def govern(self, ctx: CallContext, bound: BoundQuery) -> GovernedQuery:
        """Admit every requested object, compute every scan policy, qualify columns against
        the governed schema (stars expand to visible columns only; explicit denied columns
        raise COLUMN_DENIED), build each governed scan, compute output lineage and masked
        flags, and seal the result. Raises RELATION_DENIED, COLUMN_DENIED, UNKNOWN_COLUMN,
        CROSS_SOURCE_DENIED, ROW_POLICY_MISSING, ATTRIBUTE_MISSING."""
        ...

    def explain_grants(
        self, ctx: CallContext, request: ExplainGrantsRequest
    ) -> GrantExplanation: ...

    def audit_grants(
        self, ctx: CallContext, request: AuditGrantsRequest
    ) -> AuditGrantsResponse: ...

    def lint(self) -> Sequence[LintFinding]:
        """Dangling references, wildcard grants, missing row rules, unmasked tagged columns,
        cycles in ``via`` rules. Run by ``warded check`` and at startup."""
        ...


# --------------------------------------------------------------------------- WP-5 plan, execute


class Planner(Protocol):
    def plan(self, governed: GovernedQuery, page: PageSpec, ctx: CallContext) -> Plan:
        """Verify the seal, then push the whole query to one source when possible; otherwise
        split into per-source fragments plus a DuckDB remainder. Apply pagination. Raises
        CROSS_SOURCE_DENIED when federation is disabled or a source opts out."""
        ...


class Executor(Protocol):
    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        """Run fragments (in parallel where possible), load cross-source fragments into an
        in-memory DuckDB, run the remainder, return one page. Every statement gets
        ``min(server statement timeout, plan.page.statement_timeout_s, time left before
        ctx.deadline)``. Raises FRAGMENT_TOO_LARGE, TIMEOUT, SOURCE_UNAVAILABLE,
        SOURCE_ERROR, RESULT_TOO_LARGE."""
        ...


class ResultCache(Protocol):
    """Optional fragment cache keyed on (source, rendered governed SQL, config version)."""

    def get(self, key: str) -> tuple[FetchResult, float] | None:
        """Returns (result, age in seconds) or None."""
        ...

    def put(self, key: str, value: FetchResult) -> None: ...


class CursorCodec(Protocol):
    def encode(self, payload: CursorPayload) -> str: ...

    def decode(
        self, token: str, *, tool: str, subject: str, role: str, config_version: str
    ) -> CursorPayload:
        """Verify signature, caller, role, tool and freshness. Raises INVALID_CURSOR or
        CURSOR_EXPIRED."""
        ...


# --------------------------------------------------------------------------- WP-6 service


class IdentityResolver(Protocol):
    def resolve(self, credentials: Credentials) -> Principal:
        """Verify credentials and bind role assignments from ``policies.yaml``.
        Raises UNAUTHENTICATED."""
        ...


class AuditSink(Protocol):
    def emit(self, event: AuditEvent) -> None:
        """Persist one event. Raising makes the call fail when audit.required is true."""
        ...

    def close(self) -> None: ...
