"""FastAPI REST surface. Owner: WP-6.

Routes (prefix ``server.rest_prefix``, default ``/v1``); bodies and responses are the
``warded.contracts`` models, so OpenAPI matches the MCP schemas:

=======  ==========================  ======================================
method   path                        tool
=======  ==========================  ======================================
GET      /whoami                     whoami
GET      /namespace                  list_namespace (query params)
GET      /relations/{name}           describe_relation
GET      /search                     search_glossary
POST     /query/semantic             query_semantic
POST     /query/sql                  query_sql
POST     /explain/query              explain_query
POST     /explain/grants             explain_grants
GET      /audit/grants               audit_grants
GET      /healthz, /readyz           liveness, readiness (no auth)
=======  ==========================  ======================================

Identity: ``Authorization: Bearer <token>`` (or the trusted header). Errors: the
``ErrorDetail`` body with ``ErrorSpec.http_status``; ``Retry-After`` for BUSY and
SOURCE_UNAVAILABLE. Endpoints are sync ``def`` so FastAPI runs them in its threadpool.
"""

from __future__ import annotations

from fastapi import FastAPI

from warded.service import Warded

__all__ = ["create_app"]


def create_app(app: Warded) -> FastAPI:
    raise NotImplementedError("WP-6: create_app")
