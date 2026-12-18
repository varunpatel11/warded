"""``Warded``: the in-process core every surface calls. Owner: WP-6.

MCP, REST and CLI are thin adapters over these methods, so every surface gets the same
pipeline, the same governance and the same audit record (docs/DESIGN.md section 4).

Per call, every method follows the same frame:

1. ``query_id = new_query_id()``; start an ``AuditEvent`` draft.
2. Authenticate: ``IdentityResolver.resolve(credentials)`` (UNAUTHENTICATED). Only then
   is the caller's SQL recorded from its tokens; a refused caller's SQL is only hashed.
3. Role: ``PolicyEngine.active_role(principal, request.role)`` (ROLE_NOT_ASSIGNED).
4. Build ``CallContext`` with the deadline ``limits.request_timeout_s`` after the call
   entered the frame (step 1), so resolving identity and recording the SQL count
   against it; a call already past it ends with TIMEOUT (``details.stage: request``).
5. Admission (query and explain tools): global and per-principal semaphores, never
   blocking: when full, raise BUSY with ``retry_after_s``.
6. Tool body (below).
7. Always emit the audit event (outcome ok / denied / error). When the sink fails and
   ``audit.required`` is true, the call fails with INTERNAL_ERROR and returns no data.
8. ``WardedError`` propagates to the surface with ``query_id`` set (so
   ``to_detail()`` carries it). A SQLGlot error that escaped the toolkit's own
   translation is a property of the caller's SQL: UNSUPPORTED_SQL. Any other exception
   is re-raised as ``WardedError(INTERNAL_ERROR)`` without its message.

Logging: an internal fault is logged with its class and the query id only; its message
and traceback (which can quote SQL or data values) are logged at DEBUG level, which
``warded --debug`` turns on (stderr is the operator's console in CLI and MCP stdio mode).

Tool bodies:

- ``query_sql``: decode cursor (if any) -> dialect = pinned source's or canonical ->
  ``guard_sql`` -> ``bind_sql`` (record names in the audit draft *before* authorization)
  -> ``policy.govern`` -> ``planner.plan`` -> ``executor.execute`` -> ``shape_result``.
- ``query_semantic``: decode cursor -> ``compiler.compile`` -> ``policy.govern`` ->
  plan -> execute -> shape.
- ``explain_query``: the same up to ``plan``; render fragments, policies and lineage;
  no execution.
- ``list_namespace`` / ``describe_relation`` / ``search_glossary``: catalog, registry and
  search filtered by ``policy.can(..., DISCOVER)``; column access from
  ``policy.scan_policy`` (physical) or the semantic grant (fields); next_steps only
  suggest calls the role may make.
- ``explain_grants`` / ``audit_grants``: delegate to the policy engine (explain for
  another principal resolves that principal from ``policies.yaml`` bindings).
- ``whoami``: principal, roles, active role, attributes.

Components are built by ``build_components`` (in the wiring order of
docs/BUILD-PLAN.md section 4) or injected as a ``WardedComponents`` (tests, embedding).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, NoReturn, TypeVar

import sqlglot
import sqlglot.errors
from pydantic import BaseModel, JsonValue, ValidationError
from sqlglot import exp

from warded.audit.events import AuditEvent, AuditFragment, AuditPrincipal
from warded.audit.sinks import (
    NullSink,
    build_sink,
    raw_sql_record,
    redact_literals,
    sql_fingerprint,
)
from warded.catalog import build_catalog, build_physical
from warded.config.loader import LoadedConfig, load_project
from warded.config.models import DuckDBSource, LimitsConfig
from warded.connectors import create_connector
from warded.context import CallContext, Credentials, Principal, new_query_id
from warded.contracts import (
    TOOL_MODELS,
    AuditGrantsRequest,
    AuditGrantsResponse,
    ColumnDescription,
    DescribeRelationRequest,
    ExplainGrantsRequest,
    ExplainQueryRequest,
    ExplainQueryResponse,
    FragmentView,
    GrantExplanation,
    LineageView,
    LintFinding,
    ListNamespaceRequest,
    ListNamespaceResponse,
    MeasureDescription,
    MetricDescription,
    NamespaceEntry,
    QuerySemanticRequest,
    QuerySqlRequest,
    RelationDescription,
    RelationshipDescription,
    ScanPolicyView,
    SearchGlossaryRequest,
    SearchGlossaryResponse,
    SearchHit,
    SemanticQuerySpec,
    WhoAmIRequest,
    WhoAmIResponse,
)
from warded.cursor import HmacCursorCodec, cursor_key
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.exec import ExecutorImpl, shape_result
from warded.exec.cache import TtlCache
from warded.identity import build_resolver
from warded.interfaces import (
    AuditSink,
    Catalog,
    Connector,
    CursorCodec,
    Executor,
    FieldVisibility,
    IdentityResolver,
    Planner,
    PolicyEngine,
    SearchIndex,
    SemanticCompiler,
    SemanticRegistry,
    Visibility,
)
from warded.ir import (
    BoundQuery,
    CursorPayload,
    GovernedQuery,
    PageSpec,
    Plan,
    SourceSnapshot,
)
from warded.plan import PlannerImpl
from warded.policy import build_policy_engine
from warded.results import NextStep, QueryResult, ResultColumn
from warded.sandbox import Sandbox, SandboxSpec, error_to_json
from warded.search import build_index
from warded.semantic import SemanticCompilerImpl, build_registry
from warded.sql import bind_sql, guard_sql
from warded.sql.guard import too_deep
from warded.types import (
    CANONICAL_DIALECT,
    SEMANTIC_SOURCE,
    Address,
    AuthMethod,
    ColumnInfo,
    MaskKind,
    NamespacePath,
    NodeType,
    Privilege,
    QueryMode,
    Relation,
    RelationKind,
    SourceInfo,
    Surface,
    TimeGrain,
    format_part,
    split_path,
)

__all__ = [
    "RETIRED_TOOLS",
    "Warded",
    "WardedComponents",
    "build_components",
    "sandbox_worker_app",
    "serve_contained",
]

logger = logging.getLogger("warded")

R = TypeVar("R", bound=BaseModel)

RETIRED_TOOLS: Mapping[str, str] = {}
"""Retired tool name -> replacement tool. Calls answer TOOL_RETIRED."""

_DENIED_FAMILIES = frozenset(
    {
        ErrorFamily.AUTH,
        ErrorFamily.WRITE_DENIED,
        ErrorFamily.MULTI_STATEMENT,
        ErrorFamily.FUNCTION_DENIED,
        ErrorFamily.RELATION_DENIED,
        ErrorFamily.COLUMN_DENIED,
        ErrorFamily.CROSS_SOURCE_DENIED,
    }
)
_MAX_LIST_PAGE = 500
_BUSY_RETRY_AFTER_S = 1.0
_SEARCH_SLACK = 20  # extra hits fetched so that dropping hidden fields keeps the limit


def _invalid(message: str, **details: JsonValue) -> WardedError:
    return WardedError(ErrorCode.INVALID_REQUEST, message, details=details)


# =========================================================================== components


@dataclass
class WardedComponents:
    """Everything ``Warded`` runs on. Built by ``build_components``; tests inject fakes.

    With a ``sandbox``, the query tools run in its worker processes on components built
    there from the same configuration, so injected pipeline doubles are not used: set
    ``sandbox`` to None to run the query tools in this process on these components."""

    catalog: Catalog
    registry: SemanticRegistry
    policy: PolicyEngine
    compiler: SemanticCompiler
    planner: Planner
    executor: Executor
    codec: CursorCodec
    resolver: IdentityResolver
    audit: AuditSink
    search: SearchIndex | None = None
    connectors: Mapping[str, Connector] = field(default_factory=dict)
    guard: Callable[..., exp.Expr] = guard_sql
    bind: Callable[..., BoundQuery] = bind_sql
    shape: Callable[..., QueryResult] = shape_result
    sandbox: Sandbox | None = None


def _cursor_key(config: LoadedConfig, environ: Mapping[str, str]) -> bytes:
    """The cursor signing key (``warded.cursor.cursor_key``): CONFIG_INVALID when the
    operator's secret is shorter than 32 bytes."""
    env = config.project.cursor.secret_env
    if env and not environ.get(env):
        logger.warning("cursor.secret_env %s is not set; cursors are valid for this process", env)
    return cursor_key(config.project.cursor, environ=environ)


class _NoIdentity:
    """The resolver of a sandbox worker: workers never authenticate (the server does)."""

    def resolve(self, credentials: Credentials) -> Principal:
        raise WardedError(ErrorCode.UNAUTHENTICATED)


def _contained_config(config: LoadedConfig) -> LoadedConfig:
    """The configuration a sandbox worker runs: every DuckDB database it opens (a DuckDB
    source, the federation engine) may use at most half of ``limits.max_memory_mb``, so
    DuckDB's own operators stop cleanly before the sandbox stops the worker. The worker's
    spill budget, ``limits.max_spill_mb``, is split evenly over those databases (each
    DuckDB source and one federation engine), so a worker never fills more disk than
    that, whichever of them spill (security review 4, F1)."""
    limits = config.project.limits
    budget = max(64, limits.max_memory_mb // 2)
    sources = [
        s.model_copy(update={"memory_limit_mb": min(s.memory_limit_mb, budget)})
        if isinstance(s, DuckDBSource)
        else s
        for s in config.sources.sources
    ]
    databases = 1 + sum(isinstance(s, DuckDBSource) for s in sources)
    federation = config.project.federation
    project = config.project.model_copy(
        update={
            "federation": federation.model_copy(
                update={"memory_limit_mb": min(federation.memory_limit_mb, budget)}
            ),
            "limits": limits.model_copy(update={"max_spill_mb": limits.max_spill_mb // databases}),
        }
    )
    return dataclasses.replace(
        config,
        project=project,
        sources=config.sources.model_copy(update={"sources": sources}),
    )


def build_components(
    config: LoadedConfig,
    *,
    environ: Mapping[str, str],
    snapshots: Mapping[str, SourceSnapshot | None] | None = None,
    cursor_secret: bytes | None = None,
    worker: bool = False,
    spill_dir: Path | None = None,
) -> WardedComponents:
    """Connectors -> physical catalog -> semantic registry -> catalog -> policy engine
    (fails on lint errors) -> compiler -> planner -> executor (+ cache) -> cursor codec ->
    identity resolver -> audit sink -> search index -> sandbox (``limits.sandbox``).

    ``worker=True`` builds a sandbox worker's components: the server's ``snapshots``
    instead of introspection, its ``cursor_secret``, no identity, audit, search or
    sandbox of its own, and DuckDB spilling into the worker's private ``spill_dir``
    (outside a worker, DuckDB never spills)."""
    project = config.project
    limits = project.limits
    connectors: dict[str, Connector] = {}
    sandbox: Sandbox | None = None
    try:
        for source in config.sources.sources:
            connectors[source.name] = create_connector(
                source, project_dir=config.project_dir, limits=limits, spill_dir=spill_dir
            )
        physical = build_physical(config, connectors, snapshots=snapshots)
        registry = build_registry(config.models, physical=physical.lookup)
        catalog = build_catalog(physical, registry)
        policy = build_policy_engine(config, catalog, registry)
        compiler = SemanticCompilerImpl(registry, catalog)
        physical_sources = [s for s in catalog.sources() if s.source_type is not None]
        planner = PlannerImpl(
            catalog,
            limits=limits,
            federation=project.federation,
            source_dialects={s.name: s.dialect for s in physical_sources},
            source_federation={s.name: s.federation for s in physical_sources},
        )
        cache = (
            TtlCache(ttl_s=limits.cache_ttl_s, max_entry_bytes=limits.cache_max_entry_bytes)
            if limits.cache_ttl_s > 0
            else None
        )
        executor = ExecutorImpl(
            connectors,
            limits=limits,
            federation=project.federation,
            cache=cache,
            config_version=config.version,
            spill_dir=spill_dir,
        )
        key = cursor_secret if cursor_secret is not None else _cursor_key(config, environ)
        codec = HmacCursorCodec(key, ttl_s=project.cursor.ttl_s)
        resolver: IdentityResolver
        audit: AuditSink
        if worker:
            resolver, audit, search = _NoIdentity(), NullSink(), None
        else:
            resolver = build_resolver(config, environ=environ)
            audit = build_sink(project.audit, project_dir=config.project_dir)
            search = build_index(catalog, registry) if project.search.enabled else None
            if limits.sandbox:
                spec = SandboxSpec(
                    config=_contained_config(config),
                    snapshots={
                        s.name: physical.snapshots.get(s.name) for s in config.sources.sources
                    },
                    cursor_key=key,
                )
                sandbox = Sandbox(spec)
    except BaseException:
        for connector in connectors.values():
            try:
                connector.close()
            except Exception:  # best effort while failing startup
                logger.warning("closing connector %s failed during startup", connector.name)
        raise
    return WardedComponents(
        catalog=catalog,
        registry=registry,
        policy=policy,
        compiler=compiler,
        planner=planner,
        executor=executor,
        codec=codec,
        resolver=resolver,
        audit=audit,
        search=search,
        connectors=connectors,
        sandbox=sandbox,
    )


# =========================================================================== audit draft


@dataclass
class _AuditDraft:
    """Facts gathered while a call runs; becomes one ``AuditEvent``."""

    on_behalf_of: str | None = None
    mode: QueryMode | None = None
    pinned_source: str | None = None
    sql_fingerprint: str | None = None
    sql: str | None = None
    semantic: dict[str, JsonValue] | None = None
    objects: list[str] = field(default_factory=list)
    relations: list[str] = field(default_factory=list)
    columns: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    row_rules: list[str] = field(default_factory=list)
    masked_columns: list[str] = field(default_factory=list)
    fragments: list[AuditFragment] = field(default_factory=list)
    federated: bool = False
    rows_returned: int | None = None
    truncated: bool = False
    cached: bool = False


def _unique(values: Iterator[str] | Sequence[str]) -> list[str]:
    return sorted(set(values))


def _written_names(ast: exp.Expr) -> list[str]:
    names: list[str] = []
    for table in ast.find_all(exp.Table):
        parts = [p.name for p in table.parts if p.name]
        if parts:
            names.append(".".join(format_part(p) for p in parts))
    return _unique(names)


# =========================================================================== service


class Warded:
    """The governed semantic layer, in process. Thread-safe."""

    def __init__(
        self,
        config: LoadedConfig,
        *,
        environ: Mapping[str, str] | None = None,
        components: WardedComponents | None = None,
    ) -> None:
        """Build every component from a loaded config (see ``from_project``), or run on
        the given ``components``."""
        self._config = config
        env = os.environ if environ is None else environ
        parts = components if components is not None else build_components(config, environ=env)
        self._components = parts
        self._catalog = parts.catalog
        self._registry = parts.registry
        self._policy = parts.policy
        self._compiler = parts.compiler
        self._planner = parts.planner
        self._executor = parts.executor
        self._codec = parts.codec
        self._resolver = parts.resolver
        self._audit: AuditSink = parts.audit
        self._search = parts.search
        self._version = config.version
        limits = config.project.limits
        self._global_slots = threading.BoundedSemaphore(limits.max_concurrent_queries)
        self._inflight: dict[str, int] = {}
        self._inflight_lock = threading.Lock()
        self._closed = False
        self._role_limits = {role: self._compute_limits(role) for role in config.policies.roles}
        self._search_lock = threading.Lock()
        self._role_search: dict[str, SearchIndex] = {}

    @classmethod
    def from_project(cls, path: str | Path, *, environ: Mapping[str, str] | None = None) -> Warded:
        """Load ``warded.yaml`` and build, in order: connectors, physical catalog, semantic
        registry, catalog, policy engine (fails on lint errors), compiler, planner,
        executor (+ cache), cursor codec, identity resolver, audit sink, search index."""
        return cls(load_project(path), environ=environ)

    @property
    def config(self) -> LoadedConfig:
        return self._config

    @property
    def audit_sink(self) -> AuditSink:
        """The sink every call is recorded in."""
        return self._audit

    @audit_sink.setter
    def audit_sink(self, sink: AuditSink) -> None:
        self._audit = sink

    def authenticate(self, credentials: Credentials) -> Principal:
        return self._resolver.resolve(credentials)

    def lint(self) -> Sequence[LintFinding]:
        """Policy lint findings against the live catalog (errors already failed startup)."""
        return self._policy.lint()

    def health(self) -> dict[str, JsonValue]:
        """Readiness facts: config version and per-source status. No identity needed."""
        sources: dict[str, JsonValue] = {
            s.name: s.status.value for s in self._catalog.sources() if s.source_type is not None
        }
        return {"status": "ok", "config_version": self._version, "sources": sources}

    # ---------------------------------------------------------------- tools

    def whoami(self, credentials: Credentials, request: WhoAmIRequest) -> WhoAmIResponse:
        def body(ctx: CallContext, draft: _AuditDraft) -> WhoAmIResponse:
            p = ctx.principal
            return WhoAmIResponse(
                subject=p.subject,
                display_name=p.display_name,
                roles=list(p.roles),
                active_role=ctx.role,
                auth_method=p.auth_method,
                groups=list(p.groups),
                attributes={
                    k: (v if isinstance(v, str) else list(v)) for k, v in p.attributes.items()
                },
                next_steps=[
                    NextStep(
                        tool="list_namespace",
                        arguments={"path": ""},
                        why="See the sources you can discover.",
                    )
                ],
            )

        return self._run("whoami", credentials, request.role, body)

    def list_namespace(
        self, credentials: Credentials, request: ListNamespaceRequest
    ) -> ListNamespaceResponse:
        def body(ctx: CallContext, draft: _AuditDraft) -> ListNamespaceResponse:
            return self._list_namespace(ctx, draft, request)

        return self._run("list_namespace", credentials, request.role, body)

    def describe_relation(
        self, credentials: Credentials, request: DescribeRelationRequest
    ) -> RelationDescription:
        def body(ctx: CallContext, draft: _AuditDraft) -> RelationDescription:
            draft.objects = [request.name]
            rel = self._catalog.resolve(request.name, visible=self._visible(ctx))
            draft.objects = [str(rel.address)]
            detailed = request.detail == "detailed"
            if rel.is_physical:
                return self._describe_physical(ctx, rel, detailed)
            if rel.kind is RelationKind.METRIC:
                return self._describe_metric(ctx, rel)
            return self._describe_dataset(ctx, rel, detailed)

        return self._run("describe_relation", credentials, request.role, body)

    def search_glossary(
        self, credentials: Credentials, request: SearchGlossaryRequest
    ) -> SearchGlossaryResponse:
        def body(ctx: CallContext, draft: _AuditDraft) -> SearchGlossaryResponse:
            index = self._search_index(ctx)
            if index is None:
                raise _invalid("Glossary search is disabled on this server (search.enabled).")
            kinds = frozenset(request.kinds) if request.kinds else None
            hits = index.search(
                request.query,
                visible=self._visible(ctx),
                kinds=kinds,
                limit=request.limit + _SEARCH_SLACK,
            )
            fields: dict[str, dict[str, str]] = {}
            out: list[SearchHit] = []
            for hit in hits:
                queryable = self._hit_queryable(ctx, hit, fields)
                if queryable is not None:
                    out.append(hit.model_copy(update={"queryable": queryable}))
            out = out[: request.limit]
            steps: list[NextStep] = []
            if out:
                target = out[0].name if out[0].kind != "field" else _relation_of(out[0].name)
                if target is not None:
                    steps.append(
                        NextStep(
                            tool="describe_relation",
                            arguments={"name": target},
                            why="See columns, access and how to query the best match.",
                        )
                    )
            return SearchGlossaryResponse(hits=out, next_steps=steps)

        return self._run("search_glossary", credentials, request.role, body)

    def query_semantic(
        self, credentials: Credentials, request: QuerySemanticRequest
    ) -> QueryResult:
        return self._run(
            "query_semantic",
            credentials,
            request.role,
            self._contained("query_semantic", request, QueryResult),
            admit=True,
        )

    def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
        return self._run(
            "query_sql",
            credentials,
            request.role,
            self._contained("query_sql", request, QueryResult),
            admit=True,
            sql=request.sql,
            source=request.source,
        )

    def explain_query(
        self, credentials: Credentials, request: ExplainQueryRequest
    ) -> ExplainQueryResponse:
        return self._run(
            "explain_query",
            credentials,
            request.role,
            self._contained("explain_query", request, ExplainQueryResponse),
            admit=True,
            sql=request.sql,
            source=request.source,
        )

    # ---------------------------------------------------------------- contained bodies

    def _contained(
        self, tool: str, request: BaseModel, response: type[R]
    ) -> Callable[[CallContext, _AuditDraft], R]:
        """The body of a query tool: run in a sandbox worker when the service has a
        sandbox (``warded.sandbox``), else in this process. Either way the same body
        method answers; the worker sends back its response, error and audit facts."""

        def body(ctx: CallContext, draft: _AuditDraft) -> R:
            sandbox = self._components.sandbox
            if sandbox is None:
                return response.model_validate(self._bodies[tool](ctx, draft, request))
            # exclude_unset: the worker's request must carry the same "given" fields as
            # this one (cursor calls compare them with the call that issued the cursor)
            outcome = sandbox.run(tool, request.model_dump(mode="json", exclude_unset=True), ctx)
            _merge_draft(draft, outcome.draft)
            if outcome.error is not None:
                raise outcome.error
            if outcome.result is None:
                raise WardedError(ErrorCode.INTERNAL_ERROR, "sandbox reply without a result")
            return response.model_validate(outcome.result)

        return body

    @property
    def _bodies(self) -> dict[str, Callable[[CallContext, _AuditDraft, Any], BaseModel]]:
        return {
            "query_sql": self._query_sql_body,
            "query_semantic": self._query_semantic_body,
            "explain_query": self._explain_query_body,
        }

    def _query_semantic_body(
        self, ctx: CallContext, draft: _AuditDraft, request: QuerySemanticRequest
    ) -> QueryResult:
        limits = self.limits_for(ctx.role)
        spec = _spec_of(request)
        offset = 0
        page_size = self._page_size(request.page_size, limits)
        if request.cursor is not None:
            payload = self._decode_cursor(ctx, request.cursor, "query_semantic")
            try:
                original = SemanticQuerySpec.model_validate(payload.request)
            except ValidationError:
                raise WardedError(ErrorCode.INVALID_CURSOR) from None
            given = request.model_fields_set & set(SemanticQuerySpec.model_fields)
            if any(getattr(spec, f) != getattr(original, f) for f in given):
                raise WardedError(
                    ErrorCode.INVALID_CURSOR,
                    "The query arguments do not match the call that issued this cursor.",
                )
            spec, offset = original, payload.offset
            page_size = self._page_size(request.page_size or payload.page_size, limits)
        bound = self._compile(ctx, draft, spec)
        return self._execute(
            ctx,
            draft,
            bound,
            offset=offset,
            page_size=page_size,
            limits=limits,
            tool="query_semantic",
            request=spec.model_dump(mode="json"),
        )

    def _query_sql_body(
        self, ctx: CallContext, draft: _AuditDraft, request: QuerySqlRequest
    ) -> QueryResult:
        limits = self.limits_for(ctx.role)
        sql, source = request.sql, request.source
        offset = 0
        page_size = self._page_size(request.page_size, limits)
        if request.cursor is not None:
            payload = self._decode_cursor(ctx, request.cursor, "query_sql")
            original_sql = payload.request.get("sql")
            original_source = payload.request.get("source")
            if not isinstance(original_sql, str) or not (
                original_source is None or isinstance(original_source, str)
            ):
                raise WardedError(ErrorCode.INVALID_CURSOR)
            if (sql is not None and sql != original_sql) or (
                "source" in request.model_fields_set and source != original_source
            ):
                raise WardedError(
                    ErrorCode.INVALID_CURSOR,
                    "The query arguments do not match the call that issued this cursor.",
                )
            sql, source, offset = original_sql, original_source, payload.offset
            page_size = self._page_size(request.page_size or payload.page_size, limits)
        if sql is None:
            raise _invalid("give 'sql', or a cursor")
        bound = self._prepare_sql(ctx, draft, sql, source, limits)
        return self._execute(
            ctx,
            draft,
            bound,
            offset=offset,
            page_size=page_size,
            limits=limits,
            tool="query_sql",
            request={"sql": sql, "source": source},
        )

    def _explain_query_body(
        self, ctx: CallContext, draft: _AuditDraft, request: ExplainQueryRequest
    ) -> ExplainQueryResponse:
        limits = self.limits_for(ctx.role)
        if request.semantic is not None:
            bound = self._compile(ctx, draft, request.semantic)
        else:
            if request.sql is None:  # the contract validator guarantees one of them
                raise _invalid("give exactly one of 'semantic' or 'sql'")
            bound = self._prepare_sql(ctx, draft, request.sql, request.source, limits)
        governed = self._policy.govern(ctx, bound)
        _record_governed(draft, governed)
        page = PageSpec(
            offset=0,
            page_size=self._page_size(None, limits),
            max_rows=limits.max_rows,
            user_limit=bound.user_limit,
            statement_timeout_s=limits.statement_timeout_s,
        )
        sources = self._source_redactor(ctx, governed)
        try:
            plan = self._planner.plan(governed, page, ctx)
        except WardedError as exc:
            raise sources.error(exc) from None
        draft.federated = plan.federated
        return self._explanation(ctx, request, bound, governed, plan, sources)

    def explain_grants(
        self, credentials: Credentials, request: ExplainGrantsRequest
    ) -> GrantExplanation:
        def body(ctx: CallContext, draft: _AuditDraft) -> GrantExplanation:
            if request.object is not None:
                draft.objects = [request.object]
            if request.principal is not None and request.principal != ctx.subject:
                draft.on_behalf_of = request.principal
            return self._policy.explain_grants(ctx, request)

        return self._run("explain_grants", credentials, request.role, body)

    def audit_grants(
        self, credentials: Credentials, request: AuditGrantsRequest
    ) -> AuditGrantsResponse:
        def body(ctx: CallContext, draft: _AuditDraft) -> AuditGrantsResponse:
            draft.objects = [request.path] if request.path else []
            return self._policy.audit_grants(ctx, request)

        return self._run("audit_grants", credentials, request.role, body)

    # ---------------------------------------------------------------- dispatch

    def call(self, tool: str, credentials: Credentials, arguments: Mapping[str, Any]) -> BaseModel:
        """Validate ``arguments`` against ``contracts.TOOL_MODELS[tool]`` (INVALID_REQUEST,
        with pydantic's messages as details) and run the tool. Unknown tool names raise
        INVALID_REQUEST; retired names raise TOOL_RETIRED with ``details.replacement``."""
        if tool in RETIRED_TOOLS:
            replacement = RETIRED_TOOLS[tool]
            self._refuse(
                tool,
                credentials,
                WardedError(
                    ErrorCode.TOOL_RETIRED,
                    f"The tool '{tool}' was retired; use '{replacement}'.",
                    details={"replacement": replacement},
                ),
            )
        models = TOOL_MODELS.get(tool)
        if models is None:
            self._refuse(
                tool[:100],
                credentials,
                _invalid(f"Unknown tool '{tool[:100]}'.", tools=list(TOOL_MODELS)),
            )
        if not isinstance(arguments, Mapping):
            self._refuse(tool, credentials, _invalid("Arguments must be a JSON object."))
        try:
            request = models[0].model_validate(dict(arguments))
        except ValidationError as exc:
            self._refuse(tool, credentials, _validation_error(exc), arguments)
        handlers: dict[str, Callable[[Credentials, Any], BaseModel]] = {
            "whoami": self.whoami,
            "list_namespace": self.list_namespace,
            "describe_relation": self.describe_relation,
            "search_glossary": self.search_glossary,
            "query_semantic": self.query_semantic,
            "query_sql": self.query_sql,
            "explain_query": self.explain_query,
            "explain_grants": self.explain_grants,
            "audit_grants": self.audit_grants,
        }
        return handlers[tool](credentials, request)

    def close(self) -> None:
        """Close connectors and the audit sink."""
        if self._closed:
            return
        self._closed = True
        if self._components.sandbox is not None:
            try:
                self._components.sandbox.close()
            except Exception:
                logger.exception("closing the sandbox failed")
        for connector in self._components.connectors.values():
            try:
                connector.close()
            except Exception:
                logger.exception("closing connector failed")
        try:
            self._audit.close()
        except Exception:
            logger.exception("closing the audit sink failed")

    def __enter__(self) -> Warded:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------------- frame

    def _run(
        self,
        tool: str,
        credentials: Credentials,
        role: str | None,
        body: Callable[[CallContext, _AuditDraft], R],
        *,
        admit: bool = False,
        sql: str | None = None,
        source: str | None = None,
    ) -> R:
        """Run one tool call in the frame. ``sql`` is the caller's SQL, recorded from its
        tokens as soon as the caller is known, so a call refused before the body (an
        unknown role, a full budget) is still fingerprinted in the audit record. The SQL
        of a caller whose credentials are refused is only hashed (``sha256-raw:``), never
        tokenized (security review 5, N1).

        The deadline (``limits.request_timeout_s``) starts when the call enters, so the
        time spent resolving identity and recording the SQL counts against it, as does
        starting a sandbox worker (security review 4, F5)."""
        query_id = new_query_id()
        started = time.monotonic()
        deadline = started + self._config.project.limits.request_timeout_s
        draft = _AuditDraft()
        principal: Principal | None = None
        active: str | None = None
        result: R | None = None
        error: WardedError | None = None
        try:
            try:
                principal = self._resolver.resolve(credentials)
            except Exception:
                if sql is not None:
                    draft.sql_fingerprint = _raw_fingerprint(sql)
                raise
            if sql is not None:
                self._note_sql(draft, sql, source, self._config.project.limits)
            active = self._policy.active_role(principal, role)
            ctx = CallContext(
                query_id=query_id,
                principal=principal,
                role=active,
                surface=credentials.surface,
                tool=tool,
                deadline=deadline,
                started_at=started,
            )
            if ctx.remaining_s() <= 0:
                raise WardedError(
                    ErrorCode.TIMEOUT,
                    "The request ran past its time limit before it could start.",
                    details={"stage": "request"},
                )
            with self._admit(ctx) if admit else nullcontext():
                result = body(ctx, draft)
        except WardedError as exc:
            error = exc
            if exc.code is ErrorCode.INTERNAL_ERROR:  # its text is for the debug log only
                _log_internal(tool, query_id, exc)
                error = WardedError(ErrorCode.INTERNAL_ERROR)
            elif "error_id" in exc.details:  # a backend error: tie its log line to the call
                logger.info(
                    "%s in %s (query_id=%s, error_id=%s)",
                    exc.code,
                    tool,
                    query_id,
                    exc.details["error_id"],
                )
        except Exception as exc:
            error = _unexpected_error(tool, query_id, exc)
        error = self._emit(
            tool=tool,
            query_id=query_id,
            credentials=credentials,
            principal=principal,
            role=active,
            draft=draft,
            error=error,
            duration_ms=(time.monotonic() - started) * 1000.0,
        )
        if error is not None:
            error.query_id = query_id
            raise error
        if result is None:  # pragma: no cover - body always returns or raises
            raise WardedError(ErrorCode.INTERNAL_ERROR)
        return result

    def refuse(
        self,
        tool: str,
        credentials: Credentials,
        error: WardedError,
        arguments: Mapping[str, Any] | None = None,
        *,
        fingerprint: str | None = None,
    ) -> NoReturn:
        """Audit and raise a refusal a surface made before it could call the tool, such as
        a request without credentials or a body that is not a JSON object. Every refusal
        is audited, with the principal when the credentials are valid and the SQL's
        fingerprint when ``arguments`` carry SQL. ``fingerprint`` stands for arguments the
        surface never parsed: ``sha256-body:`` over the raw request body."""
        self._refuse(tool[:100], credentials, error, arguments, fingerprint=fingerprint)

    def _refuse(
        self,
        tool: str,
        credentials: Credentials,
        error: WardedError,
        arguments: Mapping[str, Any] | None = None,
        *,
        fingerprint: str | None = None,
    ) -> NoReturn:
        """Audit and raise a refusal found before the tool body (validation, retired or
        unknown tools). The principal is recorded when the credentials are valid. SQL in
        ``arguments`` is fingerprinted from its tokens when the caller is known, and only
        hashed (``sha256-raw:``) when it is not: an unknown caller's input is never
        tokenized (security review 5, N1)."""
        query_id = new_query_id()
        draft = _AuditDraft()
        principal: Principal | None = None
        try:
            principal = self._resolver.resolve(credentials)
        except WardedError:
            principal = None
        except Exception:
            logger.exception("identity resolution failed while refusing %s", tool)
        if fingerprint is not None:
            draft.sql_fingerprint = fingerprint
        elif isinstance(arguments, Mapping):
            sql, source = arguments.get("sql"), arguments.get("source")
            if isinstance(sql, str) and principal is None:
                draft.sql_fingerprint = _raw_fingerprint(sql)
            elif isinstance(sql, str):
                source_name = source if isinstance(source, str) else None
                self._note_sql(draft, sql, source_name, self._config.project.limits)
        final = self._emit(
            tool=tool,
            query_id=query_id,
            credentials=credentials,
            principal=principal,
            role=None,
            draft=draft,
            error=error,
            duration_ms=0.0,
        )
        final = final if final is not None else error
        final.query_id = query_id
        raise final

    def _emit(
        self,
        *,
        tool: str,
        query_id: str,
        credentials: Credentials,
        principal: Principal | None,
        role: str | None,
        draft: _AuditDraft,
        error: WardedError | None,
        duration_ms: float,
    ) -> WardedError | None:
        """Write the audit event. Returns the error the call ends with (INTERNAL_ERROR
        when a required audit write failed)."""
        if error is None:
            outcome: Literal["ok", "denied", "error"] = "ok"
        elif error.family in _DENIED_FAMILIES:
            outcome = "denied"
        else:
            outcome = "error"
        try:
            event = AuditEvent(
                event_id=uuid.uuid4().hex,
                query_id=query_id,
                surface=credentials.surface,
                tool=tool,
                principal=(
                    AuditPrincipal(
                        subject=principal.subject, role=role, auth_method=principal.auth_method
                    )
                    if principal is not None
                    else None
                ),
                on_behalf_of=draft.on_behalf_of,
                outcome=outcome,
                error_code=error.code if error else None,
                error_family=error.family if error else None,
                stage=error.stage if error else None,
                mode=draft.mode,
                pinned_source=draft.pinned_source,
                sql_fingerprint=draft.sql_fingerprint,
                sql=draft.sql,
                semantic=draft.semantic,
                objects=draft.objects,
                relations=draft.relations,
                columns=draft.columns,
                unresolved=draft.unresolved,
                row_rules=draft.row_rules,
                masked_columns=draft.masked_columns,
                fragments=draft.fragments,
                federated=draft.federated,
                rows_returned=draft.rows_returned,
                truncated=draft.truncated,
                cached=draft.cached,
                duration_ms=round(duration_ms, 3),
                config_version=self._version,
            )
            self._audit.emit(event)
        except Exception:
            logger.exception("audit write failed (query_id=%s)", query_id)
            if self._config.project.audit.required:
                return WardedError(ErrorCode.INTERNAL_ERROR)
        return error

    @contextmanager
    def _admit(self, ctx: CallContext) -> Iterator[None]:
        role_def = self._config.policies.roles.get(ctx.role)
        role_cap = role_def.limits.max_concurrent if role_def and role_def.limits else None
        per_principal = role_cap or self._config.project.limits.max_concurrent_per_principal
        if not self._global_slots.acquire(blocking=False):
            raise WardedError(
                ErrorCode.BUSY,
                "The server is running its maximum number of queries.",
                retry_after_s=_BUSY_RETRY_AFTER_S,
                details={"scope": "server"},
            )
        try:
            with self._inflight_lock:
                running = self._inflight.get(ctx.subject, 0)
                if running >= per_principal:
                    raise WardedError(
                        ErrorCode.BUSY,
                        f"You already have {running} queries running.",
                        retry_after_s=_BUSY_RETRY_AFTER_S,
                        details={"scope": "principal", "limit": per_principal},
                    )
                self._inflight[ctx.subject] = running + 1
            try:
                yield
            finally:
                with self._inflight_lock:
                    left = self._inflight.get(ctx.subject, 1) - 1
                    if left > 0:
                        self._inflight[ctx.subject] = left
                    else:
                        self._inflight.pop(ctx.subject, None)
        finally:
            self._global_slots.release()

    # ---------------------------------------------------------------- helpers

    def _compute_limits(self, role: str) -> LimitsConfig:
        base = self._config.project.limits
        role_def = self._config.policies.roles.get(role)
        overrides = role_def.limits if role_def is not None else None
        if overrides is None:
            return base
        update: dict[str, Any] = {}
        if overrides.max_rows is not None:
            update["max_rows"] = min(base.max_rows, overrides.max_rows)
        if overrides.statement_timeout_s is not None:
            update["statement_timeout_s"] = min(
                base.statement_timeout_s, overrides.statement_timeout_s
            )
        return base.model_copy(update=update) if update else base

    def limits_for(self, role: str) -> LimitsConfig:
        """Limits for one role: the server limits, narrowed by the role's ``limits``
        (a role can lower ``max_rows`` and the statement timeout, never raise them)."""
        return self._role_limits.get(role) or self._config.project.limits

    def _visible(self, ctx: CallContext) -> Visibility:
        def visible(path: NamespacePath) -> bool:
            return self._policy.can(ctx, path, Privilege.DISCOVER)

        return visible

    def _search_index(self, ctx: CallContext) -> SearchIndex | None:
        """The glossary index for the caller's role. A role that restricted tags hide
        columns or fields from searches its own index, built once without them, so a
        hidden column never matches, shows in a snippet or shifts a score (security
        review 3). Other roles share the server's index."""
        if self._search is None:
            return None
        with self._search_lock:
            cached = self._role_search.get(ctx.role)
        if cached is not None:
            return cached
        left_out: dict[Address, frozenset[str]] = {}
        for rel in [*self._registry.relations(), *self._catalog.relations()]:
            if rel.is_physical:
                names = self._policy.hidden_columns(ctx, rel)
            elif rel.kind is RelationKind.MODEL:
                names = self._policy.hidden_fields(ctx, rel.address)
            else:
                names = frozenset()
            if names:
                left_out[rel.address] = names
        index: SearchIndex = self._search
        if left_out:
            index = build_index(
                self._catalog,
                self._registry,
                hidden=lambda rel: left_out.get(rel.address, frozenset()),
            )
        with self._search_lock:
            return self._role_search.setdefault(ctx.role, index)

    def _field_visibility(self, ctx: CallContext) -> FieldVisibility:
        """Model fields the caller may see: not those that read a column restricted tags
        hide from the role (they resolve exactly like fields that do not exist)."""
        hidden: dict[Address, frozenset[str]] = {}

        def shown(dataset: Address, name: str) -> bool:
            if dataset not in hidden:
                hidden[dataset] = self._policy.hidden_fields(ctx, dataset)
            return name.lower() not in hidden[dataset]

        return shown

    def _page_size(self, requested: int | None, limits: LimitsConfig) -> int:
        size = requested or limits.default_page_size
        return max(1, min(size, limits.max_page_size))

    def _decode_cursor(self, ctx: CallContext, token: str, tool: str) -> CursorPayload:
        return self._codec.decode(
            token, tool=tool, subject=ctx.subject, role=ctx.role, config_version=self._version
        )

    def _pinned_source(self, ctx: CallContext, source: str) -> SourceInfo:
        """The pinned source, if it exists and the caller may discover it. Hidden and
        missing sources fail identically (UNKNOWN_SOURCE)."""
        visible = [
            s.name
            for s in self._catalog.sources()
            if s.source_type is not None
            and self._policy.can(ctx, NamespacePath((s.name,)), Privilege.DISCOVER)
        ]
        if source == SEMANTIC_SOURCE:
            raise WardedError(
                ErrorCode.UNKNOWN_SOURCE,
                "'semantic' holds curated models; query them with query_semantic.",
                candidates=sorted(visible),
            )
        if source not in visible:
            raise WardedError(
                ErrorCode.UNKNOWN_SOURCE,
                f"No source named '{source}' is visible to you.",
                candidates=sorted(visible),
            )
        return self._catalog.source(source)

    def _note_sql(
        self, draft: _AuditDraft, sql: str, source: str | None, limits: LimitsConfig
    ) -> None:
        """Record a known caller's SQL in the audit draft from its tokens, before it is
        parsed, so a refused attempt is still fingerprinted and searchable by the names it
        wrote (literals redacted). SQL longer than ``max_sql_chars`` is only hashed, as is
        the SQL of a caller whose credentials are refused (never passed here)."""
        draft.mode = QueryMode.SQL
        draft.pinned_source = source
        if len(sql) > limits.max_sql_chars:
            draft.sql_fingerprint = _raw_fingerprint(sql)
            return
        audit_cfg = self._config.project.audit
        record = raw_sql_record(
            sql, dialect=self._token_dialect(source), redact=audit_cfg.redact_literals
        )
        draft.sql_fingerprint = record.fingerprint
        draft.sql = record.sql if audit_cfg.include_sql else None
        draft.objects = record.objects

    def _token_dialect(self, source: str | None) -> str:
        if source is not None:
            try:
                return self._catalog.source(source).dialect
            except WardedError:
                pass
        return CANONICAL_DIALECT

    def _sql_gate(self, ctx: CallContext, source: str | None) -> None:
        """SQL is a capability of the source, checked before anything is parsed: a
        pinned call needs the source gate on that source (``discover`` alone is not
        enough, even for SQL that names no table); an unpinned call needs it on at least
        one source. Tables named in the SQL are gated again by the binder and govern."""
        if source is not None:
            if not self._policy.can_query_source(ctx, source):
                raise WardedError(
                    ErrorCode.RELATION_DENIED,
                    f"Your role may not query source {source!r} with SQL.",
                    hint="Call explain_grants on the source, or use a semantic metric.",
                    details={"source": source},
                )
            return
        physical = [s.name for s in self._catalog.sources() if s.source_type is not None]
        if not any(self._policy.can_query_source(ctx, name) for name in physical):
            raise WardedError(
                ErrorCode.RELATION_DENIED,
                "Your role may not run SQL on any source.",
                hint="Use query_semantic with a metric your role may query.",
            )

    def _prepare_sql(
        self,
        ctx: CallContext,
        draft: _AuditDraft,
        sql: str,
        source: str | None,
        limits: LimitsConfig,
    ) -> BoundQuery:
        audit_cfg = self._config.project.audit
        self._note_sql(draft, sql, source, limits)
        if len(sql) > limits.max_sql_chars:
            raise _invalid(
                f"The SQL is longer than {limits.max_sql_chars} characters.",
                max_sql_chars=limits.max_sql_chars,
            )
        dialect = CANONICAL_DIALECT
        if source is not None:
            dialect = self._pinned_source(ctx, source).dialect
        self._sql_gate(ctx, source)
        ast = self._components.guard(sql, dialect=dialect, max_rows=limits.max_rows)
        draft.sql_fingerprint = sql_fingerprint(ast, dialect=dialect)
        if audit_cfg.include_sql:
            draft.sql = (
                redact_literals(ast, dialect=dialect)
                if audit_cfg.redact_literals
                else ast.sql(dialect=dialect, comments=False)
            )
        draft.objects = _written_names(ast)
        bound = self._components.bind(
            ast,
            dialect=dialect,
            catalog=self._catalog,
            pinned_source=source,
            visible=self._visible(ctx),
            source_gate=lambda name: self._policy.can_query_source(ctx, name),
            input_sql=sql,
        )
        _record_bound(draft, bound)
        return bound

    def _compile(self, ctx: CallContext, draft: _AuditDraft, spec: SemanticQuerySpec) -> BoundQuery:
        draft.mode = QueryMode.SEMANTIC
        draft.semantic = {
            "metrics": list(spec.metrics),
            "dimensions": list(spec.dimensions),
            "filter_fields": [f.field for f in spec.filters],
            "time_grain": spec.time_grain.value if spec.time_grain else None,
            "order_by": [o.field for o in spec.order_by],
            "limit": spec.limit,
        }
        draft.objects = [*spec.metrics, *spec.dimensions]
        try:
            bound = self._compiler.compile(
                spec, visible=self._visible(ctx), fields=self._field_visibility(ctx)
            )
        except WardedError as exc:
            draft.unresolved = _unresolved_names(exc, spec)
            raise
        _record_bound(draft, bound)
        return bound

    def _execute(
        self,
        ctx: CallContext,
        draft: _AuditDraft,
        bound: BoundQuery,
        *,
        offset: int,
        page_size: int,
        limits: LimitsConfig,
        tool: str,
        request: dict[str, JsonValue],
    ) -> QueryResult:
        governed = self._policy.govern(ctx, bound)
        _record_governed(draft, governed)
        page = PageSpec(
            offset=offset,
            page_size=page_size,
            max_rows=limits.max_rows,
            user_limit=bound.user_limit,
            statement_timeout_s=limits.statement_timeout_s,
        )
        sources = self._source_redactor(ctx, governed)
        try:
            plan = self._planner.plan(governed, page, ctx)
            draft.federated = plan.federated
            raw = self._executor.execute(plan, ctx)
            draft.fragments = [
                AuditFragment(
                    fragment_id=s.fragment_id,
                    source=s.source,
                    rows=s.rows,
                    elapsed_ms=round(s.elapsed_ms, 3),
                    cached=s.cached,
                )
                for s in raw.stats
            ]
            draft.cached = raw.cached
            result = self._components.shape(
                raw,
                plan,
                ctx,
                tool=tool,
                request=request,
                codec=self._codec,
                limits=limits,
                config_version=self._version,
            )
        except WardedError as exc:
            # Errors from planning and execution name the sources they reached; a source
            # the caller cannot discover is named 'semantic' instead (security review 3).
            raise sources.error(exc) from None
        draft.rows_returned = len(result.rows)
        draft.truncated = result.annotations.truncated
        return self._redact_result(ctx, bound, governed, result, sources)

    def _redact_result(
        self,
        ctx: CallContext,
        bound: BoundQuery,
        governed: GovernedQuery,
        result: QueryResult,
        sources: _SourceRedactor,
    ) -> QueryResult:
        """A result names the sources it read and, in warnings, the relations fragments
        read. A relation the caller cannot discover is named by the dataset that reads it
        instead (as in explain); a source the caller cannot discover is named 'semantic'
        (security review 3: a marketing role saw ``sources: ["shop"]``)."""
        hidden = self._hidden_scans(ctx, governed)
        unseen: set[Address] = set().union(*hidden.values()) if hidden else set()
        shown = _namer(unseen, self._fields_by_physical(ctx, bound) if unseen else {})
        annotations = result.annotations
        warnings = [sources.text(_redact_addresses(w, unseen, shown)) for w in annotations.warnings]
        update: dict[str, Any] = {
            "warnings": list(dict.fromkeys(warnings)),
            "sources": sources.names(annotations.sources),
        }
        return result.model_copy(update={"annotations": annotations.model_copy(update=update)})

    def _source_redactor(self, ctx: CallContext, governed: GovernedQuery) -> _SourceRedactor:
        """Redaction of the sources ``governed`` reads that the caller cannot discover
        (none for callers with ``explain_any``)."""
        if self._policy.can(ctx, NamespacePath(), Privilege.EXPLAIN_ANY):
            return _SourceRedactor(frozenset())
        hidden = frozenset(
            s
            for s in governed.sources
            if not self._policy.can(ctx, NamespacePath((s,)), Privilege.DISCOVER)
        )
        return _SourceRedactor(hidden)

    def _explanation(
        self,
        ctx: CallContext,
        request: ExplainQueryRequest,
        bound: BoundQuery,
        governed: GovernedQuery,
        plan: Plan,
        sources: _SourceRedactor,
    ) -> ExplainQueryResponse:
        # Explain shows only what the caller may discover. A scan that reads a relation
        # the caller cannot discover (a metric's physical tables, a via rule's parent)
        # keeps its row rule names, but not its SQL, predicate or backend names; a hidden
        # relation is shown as the model dataset that reads it (security review F6). A
        # source the caller cannot discover is named 'semantic', with no dialect, in the
        # sources, fragments, warnings and errors (security review 3).
        hidden = self._hidden_scans(ctx, governed)
        unseen: set[Address] = set().union(*hidden.values()) if hidden else set()
        fields_of = self._fields_by_physical(ctx, bound) if unseen else {}
        shown = _namer(unseen, fields_of)
        hidden_text = "-- hidden: reads relations your role cannot discover"

        fragments = [
            FragmentView(
                id=f.fragment_id,
                source=sources.name(f.source),
                dialect=SEMANTIC_SOURCE if sources.hides(f.source) else f.dialect,
                sql=(
                    hidden_text
                    if hidden.keys() & set(f.scan_ids) or sources.hides(f.source)
                    else f.sql
                ),
                row_cap=None if f.final else f.row_cap,
            )
            for f in plan.fragments
        ]
        policies: list[ScanPolicyView] = []
        for scan_id, scan in sorted(governed.scans.items()):
            own = scan.address not in unseen
            predicate = scan.policy.row_predicate
            policies.append(
                ScanPolicyView(
                    relation=shown(scan.address),
                    row_rules=[r.name for r in scan.policy.row_rules],
                    row_predicate=(
                        predicate.sql(dialect=CANONICAL_DIALECT)
                        if predicate is not None and scan_id not in hidden
                        else None
                    ),
                    masked_columns=(
                        {m.column: m.kind for m in scan.policy.masks.values()} if own else {}
                    ),
                    hidden_column_count=scan.policy.hidden_column_count if own else 0,
                )
            )
        lineage = [
            LineageView(
                output=o.name,
                inputs=_visible_inputs(o.lineage, unseen, fields_of),
                masked=o.masked,
                transform=o.transform,
            )
            for o in plan.output
        ]
        warnings = list(
            dict.fromkeys(sources.text(_redact_addresses(w, unseen, shown)) for w in plan.warnings)
        )
        remainder = plan.remainder_sql if not hidden else hidden_text
        columns = [
            ResultColumn(name=o.name, type=o.data_type, masked=o.masked) for o in plan.output
        ]
        steps: list[NextStep] = []
        if request.semantic is not None:
            steps.append(
                NextStep(
                    tool="query_semantic",
                    arguments=request.semantic.model_dump(mode="json", exclude_defaults=True),
                    why="Run this query.",
                )
            )
        elif request.sql is not None:
            args: dict[str, JsonValue] = {"sql": request.sql}
            if request.source is not None:
                args["source"] = request.source
            steps.append(NextStep(tool="query_sql", arguments=args, why="Run this query."))
        return ExplainQueryResponse(
            query_id=ctx.query_id,
            mode=bound.mode,
            sources=sources.names(sorted(governed.sources)),
            federated=plan.federated,
            input_sql=bound.input_sql,
            fragments=fragments,
            remainder_sql=remainder if plan.remainder_sql is not None else None,
            policies=policies,
            lineage=lineage,
            output_columns=columns,
            warnings=warnings,
            next_steps=steps,
        )

    def _hidden_scans(self, ctx: CallContext, governed: GovernedQuery) -> dict[str, set[Address]]:
        """Scan id -> the relations its governed select reads that the caller cannot
        discover (the scanned relation itself, or a ``via`` parent). Empty for callers
        with ``explain_any``."""
        if self._policy.can(ctx, NamespacePath(), Privilege.EXPLAIN_ANY):
            return {}
        out: dict[str, set[Address]] = {}
        for scan_id, scan in governed.scans.items():
            reads = {scan.address} | self._backend_reads(scan.source, scan.select)
            unseen = {a for a in reads if not self._policy.can(ctx, a.path, Privilege.DISCOVER)}
            if unseen:
                out[scan_id] = unseen
        return out

    def _backend_reads(self, source: str, select: exp.Expr) -> set[Address]:
        """Catalog addresses of the backend tables a governed select reads."""
        names = {tuple(p.name.lower() for p in table.parts) for table in select.find_all(exp.Table)}
        return {
            rel.address
            for rel in self._catalog.relations(source=source)
            if tuple(p.lower() for p in rel.backend_name) in names
        }

    def _fields_by_physical(
        self, ctx: CallContext, bound: BoundQuery
    ) -> dict[Address, tuple[Address, dict[str, str]]]:
        """Physical relation -> (the discoverable dataset of the query's model that reads
        it, its plain-column fields by lower-cased column)."""
        if bound.semantic is None:
            return {}
        model = bound.semantic.model
        out: dict[Address, tuple[Address, dict[str, str]]] = {}
        for rel in self._registry.relations():
            if rel.kind is not RelationKind.MODEL or rel.address.path.parent() != model:
                continue
            if not self._policy.can(ctx, rel.address.path, Privilege.DISCOVER):
                continue
            view = self._registry.dataset(rel.address)
            if view.physical in out:
                continue
            columns: dict[str, str] = {}
            for view_field in view.fields:
                column = _plain_column(view_field.expression_sql)
                if column is not None:
                    columns.setdefault(column.lower(), view_field.name)
            out[view.physical] = (rel.address, columns)
        return out

    # ---------------------------------------------------------------- discovery

    def _list_namespace(
        self, ctx: CallContext, draft: _AuditDraft, request: ListNamespaceRequest
    ) -> ListNamespaceResponse:
        path_text, kind, search = request.path, request.kind, request.search
        offset = 0
        page_size = min(request.page_size or self._config.project.limits.default_page_size, 500)
        if request.cursor is not None:
            payload = self._decode_cursor(ctx, request.cursor, "list_namespace")
            original = ListNamespaceRequest.model_validate(
                {k: v for k, v in payload.request.items() if k in ("path", "kind", "search")}
            )
            for name in ("path", "kind", "search"):
                if name in request.model_fields_set and getattr(request, name) != getattr(
                    original, name
                ):
                    raise WardedError(
                        ErrorCode.INVALID_CURSOR,
                        "The arguments do not match the call that issued this cursor.",
                    )
            path_text, kind, search = original.path, original.kind, original.search
            offset = payload.offset
            page_size = min(request.page_size or payload.page_size, _MAX_LIST_PAGE)
        draft.objects = [path_text] if path_text else []
        try:
            path = NamespacePath.parse(path_text)
        except ValueError as exc:
            raise _invalid(f"Invalid path: {exc}", argument="path") from None
        if path.depth >= 4:
            raise _invalid(
                "The path names a relation; call describe_relation for it.", argument="path"
            )
        if path.depth > 0 and not self._policy.can(ctx, path, Privilege.DISCOVER):
            code = ErrorCode.UNKNOWN_SOURCE if path.depth == 1 else ErrorCode.UNKNOWN_RELATION
            raise WardedError(code, f"Nothing named '{path_text}' is visible to you.")
        needle = search.lower() if search else None
        entries: list[NamespaceEntry] = []
        for child in self._catalog.children(path):
            if not self._policy.can(ctx, child.path, Privilege.DISCOVER):
                continue
            if kind is not None and child.node_type is NodeType.RELATION and child.kind != kind:
                continue
            text = f"{child.name}\n{child.description or ''}".lower()
            if needle is not None and needle not in text:
                continue
            entries.append(
                NamespaceEntry(
                    name=child.name,
                    path=str(child.path),
                    node_type=child.node_type,
                    kind=child.kind,
                    description=child.description,
                    queryable=self._node_queryable(ctx, child.path, child.node_type),
                    source_type=child.source_type,
                    status=child.status,
                    truncated=(
                        child.node_type is NodeType.SOURCE
                        and self._catalog.source(child.name).truncated
                    ),
                )
            )
        total = len(entries)
        page = entries[offset : offset + page_size]
        next_cursor = None
        if offset + page_size < total:
            next_cursor = self._codec.encode(
                CursorPayload(
                    tool="list_namespace",
                    request={
                        "path": path_text,
                        "kind": kind.value if kind else None,
                        "search": search,
                    },
                    offset=offset + page_size,
                    page_size=page_size,
                    subject=ctx.subject,
                    role=ctx.role,
                    config_version=self._version,
                    issued_at=time.time(),
                )
            )
        return ListNamespaceResponse(
            path=str(path),
            entries=page,
            total=total,
            next_cursor=next_cursor,
            next_steps=_listing_steps(page),
        )

    def _node_queryable(self, ctx: CallContext, path: NamespacePath, node: NodeType) -> bool:
        if self._policy.can(ctx, path, Privilege.QUERY):
            return True
        if node is NodeType.RELATION:
            return False
        return any(
            path.is_prefix_of(rel.address.path)
            and self._policy.can(ctx, rel.address.path, Privilege.QUERY)
            for rel in self._catalog.relations(source=path.parts[0])
        )

    def _hit_queryable(
        self, ctx: CallContext, hit: SearchHit, fields: dict[str, dict[str, str]]
    ) -> bool | None:
        """Whether the caller may query a search hit, or None when the hit is a field the
        caller may not even discover (a hidden field fails like a missing one). A field is
        queryable only when its dataset is and the field is not denied to the role (a
        column rule, or a join key to an excluded field), exactly as describe_relation
        and query_semantic decide (security review 2, N1)."""
        target = _relation_of(hit.name)
        if target is None:
            return False
        try:
            path = NamespacePath.parse(target)
        except ValueError:
            return False
        if hit.kind != "field":
            return self._policy.can(ctx, path, Privilege.QUERY)
        if target not in fields:
            try:
                access, _ = self._field_access(ctx, path.to_address())
            except WardedError:
                access = {}
            fields[target] = {name.lower(): level for name, (level, _) in access.items()}
        level = fields[target].get(split_path(hit.name)[-1].lower())
        if level is None:
            return None
        return level != "denied" and self._policy.can(ctx, path, Privilege.QUERY)

    def _describe_physical(
        self, ctx: CallContext, rel: Relation, detailed: bool
    ) -> RelationDescription:
        queryable = self._policy.can(ctx, rel.address.path, Privilege.QUERY)
        columns: list[ColumnDescription] = []
        hidden = 0
        row_filtered = False
        rule_names: list[str] = []
        try:
            policy = self._policy.scan_policy(ctx, rel, path="sql")
        except WardedError:
            policy = None
        if policy is None:
            queryable = False
            hidden = len(rel.columns)
        else:
            order = {c.name: i for i, c in enumerate(rel.columns)}
            by_name = {c.name: c for c in rel.columns}
            for col in policy.visible_columns:
                mask = policy.masks.get(col.name)
                columns.append(
                    _column(
                        col,
                        "masked" if mask else "clear",
                        mask.kind if mask else None,
                        detailed,
                    )
                )
            for name in policy.denied_columns:
                denied = by_name.get(name)
                if denied is not None:
                    columns.append(_column(denied, "denied", None, detailed))
            columns.sort(key=lambda c: order.get(c.name, len(order)))
            hidden = policy.hidden_column_count
            row_filtered = policy.filtered
            rule_names = [r.name for r in policy.row_rules]
        steps: list[NextStep] = []
        source = rel.address.source
        if queryable and self._policy.can_query_source(ctx, source):
            dialect = self._catalog.source(source).dialect
            readable = [c.name for c in columns if c.access != "denied"][:10]
            select = exp.select(*(exp.column(n, quoted=True) for n in readable or ["*"]))
            sql = select.from_(
                exp.table_(rel.address.relation, db=rel.address.schema, quoted=True)
            ).limit(10)
            steps.append(
                NextStep(
                    tool="query_sql",
                    arguments={"sql": sql.sql(dialect=dialect), "source": source},
                    why="Preview rows as your role sees them.",
                )
            )
        steps.append(
            NextStep(
                tool="explain_grants",
                arguments={"object": str(rel.address)},
                why="See which grant, masks and row rules apply to you here.",
            )
        )
        return RelationDescription(
            address=str(rel.address),
            kind=rel.kind,
            description=rel.description,
            owner=rel.owner,
            source_type=rel.source_type,
            queryable=queryable,
            columns=columns,
            hidden_column_count=hidden,
            row_filtered=row_filtered,
            row_rules=rule_names if detailed else [],
            next_steps=steps,
        )

    def _field_access(
        self, ctx: CallContext, dataset: Address
    ) -> tuple[
        dict[str, tuple[Literal["clear", "masked", "denied"], MaskKind | None]], GrantExplanation
    ]:
        explanation = self._policy.explain_grants(ctx, ExplainGrantsRequest(object=str(dataset)))
        return {c.name: (c.access, c.mask) for c in explanation.columns}, explanation

    def _describe_dataset(
        self, ctx: CallContext, rel: Relation, detailed: bool
    ) -> RelationDescription:
        view = self._registry.dataset(rel.address)
        queryable = self._policy.can(ctx, rel.address.path, Privilege.QUERY)
        access, explanation = self._field_access(ctx, rel.address)
        tags = {c.name: c.tags for c in rel.columns}
        # explain_grants lists every field the role may see; a field it leaves out reads a
        # column restricted tags hide, and is counted in hidden_column_count, never shown
        # (security review 3: it was listed as clear).
        columns = [
            ColumnDescription(
                name=f.name,
                type=f.data_type,
                description=f.description,
                access=access[f.name][0],
                mask=access[f.name][1],
                is_time=f.is_time,
                time_grains=list(f.time_grains),
                tags=sorted(tags.get(f.name, frozenset())) if detailed else [],
            )
            for f in view.fields
            if not f.hidden and f.name in access
        ]
        relationships = [
            RelationshipDescription(
                name=r.name,
                to=r.to_dataset,
                cardinality=r.cardinality.value,
                on=" AND ".join(
                    f"{r.from_dataset}.{a} = {r.to_dataset}.{b}"
                    for a, b in zip(r.from_columns, r.to_columns, strict=False)
                ),
            )
            for r in view.relationships
        ]
        measures = [
            MeasureDescription(
                name=m.name,
                expression=m.expression_sql,
                additive=m.additive,
                description=m.description,
            )
            for m in view.measures
        ]
        model = rel.address.path.parent()
        steps = [
            NextStep(
                tool="list_namespace",
                arguments={"path": str(model), "kind": RelationKind.METRIC.value},
                why="Metrics in this model aggregate these fields.",
            )
        ]
        return RelationDescription(
            address=str(rel.address),
            kind=rel.kind,
            description=view.description or rel.description,
            owner=rel.owner,
            queryable=queryable,
            columns=columns,
            hidden_column_count=explanation.hidden_column_count,
            row_filtered=any(r.result != "all_rows" for r in explanation.row_rules),
            row_rules=[r.name for r in explanation.row_rules] if detailed else [],
            primary_key=list(view.primary_key),
            relationships=relationships,
            measures=measures,
            synonyms=list(view.synonyms),
            instructions=view.instructions,
            next_steps=steps,
        )

    def _describe_metric(self, ctx: CallContext, rel: Relation) -> RelationDescription:
        metric = self._registry.metric(rel.address)
        queryable = self._policy.can(ctx, rel.address.path, Privilege.QUERY)
        model = rel.address.path.parent()
        usable: dict[str, set[str]] = {}
        dimensions: list[str] = []
        time_dimensions: list[str] = []
        grains: list[TimeGrain] = []
        for dim in self._registry.dimensions_for(rel.address):
            dataset, _, field_name = dim.partition(".")
            if dataset not in usable:
                dataset_path = model.child(dataset)
                usable[dataset] = set()
                if self._policy.can(ctx, dataset_path, Privilege.DISCOVER):
                    access, _ = self._field_access(ctx, dataset_path.to_address())
                    # fields explain_grants lists and does not deny: a hidden field (one
                    # that reads a column restricted tags hide) is not listed at all
                    usable[dataset] = {n for n, (a, _) in access.items() if a != "denied"}
            if field_name not in usable[dataset]:
                continue
            dimensions.append(dim)
            view = self._registry.dataset(model.child(dataset).to_address())
            for f in view.fields:
                if f.name == field_name and f.is_time:
                    time_dimensions.append(dim)
                    if metric.time_dimension in (None, dim):
                        grains.extend(g for g in f.time_grains if g not in grains)
        steps: list[NextStep] = []
        if queryable:
            steps.append(
                NextStep(
                    tool="query_semantic",
                    arguments={"metrics": [f"{model.parts[-1]}.{rel.address.relation}"]},
                    why="Compute this metric (add dimensions to slice it).",
                )
            )
        else:
            steps.append(
                NextStep(
                    tool="explain_grants",
                    arguments={"object": str(rel.address)},
                    why="See why you cannot query this metric.",
                )
            )
        return RelationDescription(
            address=str(rel.address),
            kind=rel.kind,
            description=metric.description or rel.description,
            owner=rel.owner,
            queryable=queryable,
            metric=MetricDescription(
                type=metric.type,
                expression=metric.expression,
                datasets=[str(a) for a in metric.datasets],
                inputs=list(metric.inputs),
                dimensions=dimensions,
                time_dimensions=time_dimensions,
                time_grains=grains,
            ),
            synonyms=list(metric.synonyms),
            instructions=metric.instructions,
            next_steps=steps,
        )


# =========================================================================== module helpers


def _log_internal(tool: str, query_id: str, exc: BaseException) -> None:
    """An internal fault: its class and query id at ERROR level; its message and
    traceback, which can quote SQL or data values, only at DEBUG level."""
    logger.error("internal error in %s (query_id=%s): %s", tool, query_id, type(exc).__name__)
    logger.debug("internal error in %s (query_id=%s)", tool, query_id, exc_info=exc)


def _raised_by_sqlglot(exc: BaseException) -> bool:
    """True when ``exc`` was raised inside SQLGlot (its innermost frame is SQLGlot's)."""
    tb = exc.__traceback__
    if tb is None:
        return False
    while tb.tb_next is not None:
        tb = tb.tb_next
    module = tb.tb_frame.f_globals.get("__name__")
    return isinstance(module, str) and (module == "sqlglot" or module.startswith("sqlglot."))


def _unexpected_error(tool: str, query_id: str, exc: Exception) -> WardedError:
    """The stable error for an exception that is not a ``WardedError``, in the server and
    in sandbox workers alike."""
    if isinstance(exc, sqlglot.errors.SqlglotError) or (
        isinstance(exc, AssertionError) and _raised_by_sqlglot(exc)
    ):
        # SQLGlot failed on the caller's SQL somewhere its errors are not translated
        # (security review 2, L2), or one of its own assertions failed on it (an
        # assert_is in its scope analysis, security review 4): either way a property of
        # the SQL, refused with a stable code. Warded's own assertions stay internal.
        logger.warning(
            "SQL analysis failed in %s (query_id=%s): %s", tool, query_id, type(exc).__name__
        )
        logger.debug("SQL analysis failure (query_id=%s)", query_id, exc_info=exc)
        return WardedError(
            ErrorCode.UNSUPPORTED_SQL,
            "The query could not be analysed safely.",
            hint="Simplify the query: alias every table and qualify columns.",
            details={"construct": "analysis"},
        )
    if isinstance(exc, RecursionError):
        # Nesting the guard's caps let through still exhausted a recursive analysis: a
        # property of the caller's SQL, never an internal fault (security review 3).
        logger.warning("SQL nested too deeply in %s (query_id=%s)", tool, query_id)
        return too_deep()
    if isinstance(exc, MemoryError):
        logger.warning("out of memory in %s (query_id=%s)", tool, query_id)
        return WardedError(
            ErrorCode.RESULT_TOO_LARGE,
            "The query ran out of memory and was stopped.",
            hint="Filter or aggregate earlier, and avoid building large values.",
            details={"limit": "memory"},
        )
    _log_internal(tool, query_id, exc)
    return WardedError(ErrorCode.INTERNAL_ERROR)


@dataclass(frozen=True)
class _SourceRedactor:
    """How a call names the sources it reached that the caller cannot discover: as
    ``semantic``, the layer that read them on the caller's behalf, with no dialect
    (security review 3). Callers with ``explain_any`` see every name."""

    hidden: frozenset[str]

    def hides(self, source: str) -> bool:
        return source in self.hidden

    def name(self, source: str) -> str:
        return SEMANTIC_SOURCE if source in self.hidden else source

    def names(self, sources: Sequence[str]) -> list[str]:
        return sorted({self.name(s) for s in sources})

    def text(self, text: str) -> str:
        for source in sorted(self.hidden, key=len, reverse=True):
            text = re.sub(rf"(?<![\w.]){re.escape(source)}(?!\w)", SEMANTIC_SOURCE, text)
        return text

    def _json(self, value: JsonValue) -> JsonValue:
        if isinstance(value, str):
            return self.text(value)
        if isinstance(value, list):
            return [self._json(v) for v in value]
        if isinstance(value, dict):
            out: dict[str, JsonValue] = {k: self._json(v) for k, v in value.items()}
            if value.get("source") in self.hidden:
                out.pop("dialect", None)
            return out
        return value

    def error(self, exc: WardedError) -> WardedError:
        if not self.hidden:
            return exc
        details = self._json(dict(exc.details))
        return WardedError(
            exc.code,
            self.text(exc.message),
            hint=self.text(exc.hint) if exc.hint is not None else None,
            candidates=[self.text(c) for c in exc.candidates],
            position=exc.position,
            retry_after_s=exc.retry_after_s,
            details=details if isinstance(details, dict) else {},
        )


def _draft_to_json(draft: _AuditDraft) -> dict[str, JsonValue]:
    data: dict[str, JsonValue] = {}
    for name in _AuditDraft.__dataclass_fields__:
        value = getattr(draft, name)
        if name == "fragments":
            data[name] = [f.model_dump(mode="json") for f in value]
        elif isinstance(value, QueryMode):
            data[name] = value.value
        else:
            data[name] = value
    return data


def _merge_draft(draft: _AuditDraft, data: Mapping[str, Any]) -> None:
    """Take the audit facts a sandbox worker gathered (they supersede the server's)."""
    for name, value in data.items():
        if name not in _AuditDraft.__dataclass_fields__:
            continue
        if name == "fragments":
            value = [AuditFragment.model_validate(f) for f in value or []]
        elif name == "mode" and value is not None:
            value = QueryMode(value)
        setattr(draft, name, value)


# =========================================================================== sandbox worker


def sandbox_worker_app(spec: SandboxSpec) -> Warded:
    """The service a sandbox worker runs: components built from the server's
    configuration and source snapshots, no sandbox of its own (``warded.sandbox``)."""
    parts = build_components(
        spec.config,
        environ=os.environ,
        snapshots=spec.snapshots,
        cursor_secret=spec.cursor_key,
        worker=True,
        spill_dir=Path(spec.spill_dir) if spec.spill_dir is not None else None,
    )
    return Warded(spec.config, environ=os.environ, components=parts)


def serve_contained(app: Warded, data: bytes) -> dict[str, JsonValue]:
    """Answer one query tool call in a sandbox worker: JSON in (the tool, its request and
    the server's call context), a JSON-able reply out (the response or the error, and the
    audit facts). Any failure becomes a stable error, exactly as the server's frame maps
    it."""
    message = json.loads(data)
    tool = str(message["tool"])
    found = TOOL_MODELS.get(tool)
    if found is None or tool not in app._bodies:
        raise WardedError(ErrorCode.INTERNAL_ERROR, f"tool {tool!r} is not contained")
    raw = message["principal"]
    principal = Principal(
        subject=raw["subject"],
        roles=tuple(raw["roles"]),
        display_name=raw["display_name"],
        groups=tuple(raw["groups"]),
        attributes={
            k: (v if isinstance(v, str) else tuple(v)) for k, v in raw["attributes"].items()
        },
        auth_method=AuthMethod(raw["auth_method"]),
    )
    ctx = CallContext(
        query_id=str(message["query_id"]),
        principal=principal,
        role=str(message["role"]),
        surface=Surface(message["surface"]),
        tool=tool,
        deadline=time.monotonic() + float(message["remaining_s"]),
    )
    draft = _AuditDraft()
    reply: dict[str, JsonValue]
    try:
        request = found[0].model_validate(message["request"])
        result = app._bodies[tool](ctx, draft, request)
        reply = {"result": result.model_dump(mode="json")}
    except WardedError as exc:
        error = exc
        if exc.code is ErrorCode.INTERNAL_ERROR:
            _log_internal(tool, ctx.query_id, exc)
            error = WardedError(ErrorCode.INTERNAL_ERROR)
        reply = {"error": error_to_json(error)}
    except Exception as exc:
        reply = {
            "error": error_to_json(_unexpected_error(tool, ctx.query_id, exc)),
            "recycle": isinstance(exc, MemoryError),
        }
    reply["draft"] = _draft_to_json(draft)
    return reply


def _spec_of(request: QuerySemanticRequest) -> SemanticQuerySpec:
    fields = set(SemanticQuerySpec.model_fields)
    return SemanticQuerySpec.model_validate(
        {k: v for k, v in request.model_dump().items() if k in fields}
    )


def _raw_fingerprint(sql: str) -> str:
    return "sha256-raw:" + hashlib.sha256(sql.encode("utf-8", "surrogatepass")).hexdigest()


def _validation_error(exc: ValidationError) -> WardedError:
    errors: list[JsonValue] = [
        {"loc": ".".join(str(p) for p in e["loc"]) or "(root)", "msg": e["msg"], "type": e["type"]}
        for e in exc.errors(include_url=False, include_input=False)
    ]
    first = exc.errors(include_url=False, include_input=False)[0]
    loc = ".".join(str(p) for p in first["loc"]) or "arguments"
    more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
    return _invalid(f"{loc}: {first['msg']}{more}", errors=errors)


def _record_bound(draft: _AuditDraft, bound: BoundQuery) -> None:
    draft.relations = _unique([str(s.address) for s in bound.scans.values()])
    if bound.mode is QueryMode.SQL:
        draft.objects = _unique([str(r.address) for r in bound.requested]) or draft.objects
    draft.columns = _unique(
        [f"{r.address}.{format_part(c)}" for r in bound.requested for c in r.columns]
    )


def _record_governed(draft: _AuditDraft, governed: GovernedQuery) -> None:
    draft.row_rules = _unique([r.name for s in governed.scans.values() for r in s.policy.row_rules])
    draft.masked_columns = _unique(
        [
            f"{s.address}.{format_part(m.column)}"
            for s in governed.scans.values()
            for m in s.policy.masks.values()
        ]
    )


def _visible_inputs(
    inputs: Sequence[str],
    unseen: set[Address],
    fields_of: Mapping[Address, tuple[Address, dict[str, str]]],
) -> list[str]:
    """Lineage inputs, with columns of relations the caller cannot discover shown as the
    dataset fields that read them (or left out when no discoverable field does)."""
    unseen_text = {str(a): a for a in unseen}
    out: list[str] = []
    for ref in inputs:
        relation, _, column = ref.rpartition(".")
        address = unseen_text.get(relation)
        if address is None:
            out.append(ref)
            continue
        dataset, columns = fields_of.get(address, (None, {}))
        field = columns.get(column.lower())
        if dataset is not None and field is not None:
            out.append(f"{dataset}.{field}")
    return list(dict.fromkeys(out))


def _plain_column(expression_sql: str) -> str | None:
    try:
        node = sqlglot.parse_one(expression_sql, read=CANONICAL_DIALECT)
    except sqlglot.errors.ParseError:
        return None
    return node.name if isinstance(node, exp.Column) else None


def _namer(
    unseen: set[Address], fields_of: Mapping[Address, tuple[Address, dict[str, str]]]
) -> Callable[[Address], str]:
    """How a relation is named to a caller: itself when discoverable, else the model
    dataset that reads it, else ``(not discoverable)``."""

    def shown(address: Address) -> str:
        if address not in unseen:
            return str(address)
        return str(fields_of[address][0]) if address in fields_of else "(not discoverable)"

    return shown


def _redact_addresses(text: str, hidden: set[Address], shown: Callable[[Address], str]) -> str:
    for address in sorted(hidden, key=lambda a: -len(str(a))):
        text = text.replace(str(address), shown(address))
    return text


def _unresolved_names(exc: WardedError, spec: SemanticQuerySpec) -> list[str]:
    if exc.code not in (
        ErrorCode.UNKNOWN_METRIC,
        ErrorCode.UNKNOWN_DIMENSION,
        ErrorCode.AMBIGUOUS_NAME,
    ):
        return []
    for key in ("name", "metric", "dimension", "field"):
        value = exc.details.get(key)
        if isinstance(value, str):
            return [value]
    if exc.code is ErrorCode.UNKNOWN_METRIC:
        return list(spec.metrics)
    return _unique([*spec.dimensions, *(f.field for f in spec.filters)])


def _relation_of(name: str) -> str | None:
    """Address text of a search hit: the name itself, or its first four parts for a field."""
    try:
        parts = split_path(name)
    except ValueError:
        return None
    if len(parts) < 4:
        return None
    return str(NamespacePath(parts[:4]))


def _column(
    col: ColumnInfo,
    access: Literal["clear", "masked", "denied"],
    mask: MaskKind | None,
    detailed: bool,
) -> ColumnDescription:
    return ColumnDescription(
        name=col.name,
        type=col.data_type,
        native_type=col.native_type or None,
        description=col.description,
        nullable=col.nullable,
        access=access,
        mask=mask,
        is_time=col.is_time,
        tags=sorted(col.tags) if detailed else [],
    )


def _listing_steps(entries: Sequence[NamespaceEntry]) -> list[NextStep]:
    steps: list[NextStep] = []
    container = next((e for e in entries if e.node_type is not NodeType.RELATION), None)
    if container is not None:
        steps.append(
            NextStep(
                tool="list_namespace",
                arguments={"path": container.path},
                why=f"List what is inside {container.name}.",
            )
        )
    relation = next((e for e in entries if e.node_type is NodeType.RELATION), None)
    if relation is not None:
        steps.append(
            NextStep(
                tool="describe_relation",
                arguments={"name": relation.path},
                why="See columns, your access and how to query it.",
            )
        )
    return steps[:3]
