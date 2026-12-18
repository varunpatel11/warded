"""``Warded``: the in-process core every surface calls. Owner: WP-6.

MCP, REST and CLI are thin adapters over these methods, so every surface gets the same
pipeline, the same governance and the same audit record (docs/DESIGN.md section 4).

Per call, every method follows the same frame:

1. ``query_id = new_query_id()``; start an ``AuditEvent`` draft.
2. Authenticate: ``IdentityResolver.resolve(credentials)`` (UNAUTHENTICATED).
3. Role: ``PolicyEngine.active_role(principal, request.role)`` (ROLE_NOT_ASSIGNED).
4. Build ``CallContext`` with the deadline from ``limits.request_timeout_s`` (or the
   role's limits).
5. Admission (query and explain tools): global and per-principal semaphores, never
   blocking: when full, raise BUSY with ``retry_after_s``.
6. Tool body (below).
7. Always emit the audit event (outcome ok / denied / error). When the sink fails and
   ``audit.required`` is true, the call fails with INTERNAL_ERROR and returns no data.
8. ``WardedError`` propagates to the surface. Any other exception is logged with the
   query id and re-raised as ``WardedError(INTERNAL_ERROR)`` without its message.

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
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from warded.config.loader import LoadedConfig
from warded.context import Credentials, Principal
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    DescribeRelationRequest,
    ExplainGrantsRequest,
    ExplainQueryRequest,
    ExplainQueryResponse,
    GrantExplanation,
    ListNamespaceRequest,
    ListNamespaceResponse,
    QuerySemanticRequest,
    QuerySqlRequest,
    RelationDescription,
    SearchGlossaryRequest,
    SearchGlossaryResponse,
    WhoAmIRequest,
    WhoAmIResponse,
)
from warded.results import QueryResult

__all__ = ["Warded"]


class Warded:
    """The governed semantic layer, in process. Thread-safe."""

    def __init__(self, config: LoadedConfig, *, environ: Mapping[str, str] | None = None) -> None:
        """Build every component from a loaded config (see ``from_project``)."""
        raise NotImplementedError("WP-6: Warded")

    @classmethod
    def from_project(cls, path: str | Path, *, environ: Mapping[str, str] | None = None) -> Warded:
        """Load ``warded.yaml`` and build, in order: connectors, physical catalog, semantic
        registry, catalog, policy engine (fails on lint errors), compiler, planner,
        executor (+ cache), cursor codec, identity resolver, audit sink, search index."""
        raise NotImplementedError("WP-6: Warded.from_project")

    @property
    def config(self) -> LoadedConfig:
        raise NotImplementedError

    def authenticate(self, credentials: Credentials) -> Principal:
        raise NotImplementedError("WP-6: authenticate")

    # ---------------------------------------------------------------- tools

    def whoami(self, credentials: Credentials, request: WhoAmIRequest) -> WhoAmIResponse:
        raise NotImplementedError("WP-6: whoami")

    def list_namespace(
        self, credentials: Credentials, request: ListNamespaceRequest
    ) -> ListNamespaceResponse:
        raise NotImplementedError("WP-6: list_namespace")

    def describe_relation(
        self, credentials: Credentials, request: DescribeRelationRequest
    ) -> RelationDescription:
        raise NotImplementedError("WP-6: describe_relation")

    def search_glossary(
        self, credentials: Credentials, request: SearchGlossaryRequest
    ) -> SearchGlossaryResponse:
        raise NotImplementedError("WP-6: search_glossary")

    def query_semantic(
        self, credentials: Credentials, request: QuerySemanticRequest
    ) -> QueryResult:
        raise NotImplementedError("WP-6: query_semantic")

    def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
        raise NotImplementedError("WP-6: query_sql")

    def explain_query(
        self, credentials: Credentials, request: ExplainQueryRequest
    ) -> ExplainQueryResponse:
        raise NotImplementedError("WP-6: explain_query")

    def explain_grants(
        self, credentials: Credentials, request: ExplainGrantsRequest
    ) -> GrantExplanation:
        raise NotImplementedError("WP-6: explain_grants")

    def audit_grants(
        self, credentials: Credentials, request: AuditGrantsRequest
    ) -> AuditGrantsResponse:
        raise NotImplementedError("WP-6: audit_grants")

    # ---------------------------------------------------------------- dispatch

    def call(self, tool: str, credentials: Credentials, arguments: Mapping[str, Any]) -> BaseModel:
        """Validate ``arguments`` against ``contracts.TOOL_MODELS[tool]`` (INVALID_REQUEST,
        with pydantic's messages as details) and run the tool. Unknown tool names raise
        INVALID_REQUEST; retired names raise TOOL_RETIRED with ``details.replacement``."""
        raise NotImplementedError("WP-6: call")

    def close(self) -> None:
        """Close connectors and the audit sink."""
        raise NotImplementedError("WP-6: close")
