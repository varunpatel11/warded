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

Arguments are validated by ``Warded.call`` against the contract models (not by FastAPI),
so a bad argument is the same INVALID_REQUEST ``ErrorDetail`` as on MCP and the CLI.
Request bodies are therefore declared as JSON objects whose OpenAPI schema is the
contract model's. GET tools take the fields of their request model as query parameters
(listed in the OpenAPI document); a list field (``kinds`` of ``search_glossary``) may be
repeated, every other parameter takes its last value, and an unknown parameter is
INVALID_REQUEST like any unknown argument.

Every request that reaches a tool route is audited, including those refused before the
service runs: no credentials (UNAUTHENTICATED, checked before the body) and a body that
is not a JSON object (INVALID_REQUEST).

``/healthz`` and ``/readyz`` need no identity, so they answer only whether the service is
up: no source names, statuses or config version. Authenticated callers see the sources
they may discover with ``list_namespace``; operators run ``warded check``.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from typing import Any

from fastapi import Body, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

from warded.context import Credentials
from warded.contracts import TOOL_MODELS
from warded.errors import ErrorCode, ErrorDetail, WardedError
from warded.service import Warded
from warded.types import Surface

__all__ = ["create_app"]

logger = logging.getLogger("warded.rest")

_PROXY_SECRET_HEADER = "x-warded-proxy-secret"  # noqa: S105 - a header name, not a secret
_RETRY_CODES = frozenset({ErrorCode.BUSY, ErrorCode.SOURCE_UNAVAILABLE})


def _prefix(app: Warded, prefix: str | None) -> str:
    if prefix is None:
        config = getattr(app, "config", None)
        prefix = config.project.server.rest_prefix if config is not None else "/v1"
    prefix = "/" + prefix.strip("/")
    return "" if prefix == "/" else prefix


def _error_response(detail: ErrorDetail, status: int) -> JSONResponse:
    headers: dict[str, str] = {}
    if detail.code in _RETRY_CODES:
        headers["Retry-After"] = str(max(1, math.ceil(detail.retry_after_s or 1.0)))
    if detail.code is ErrorCode.UNAUTHENTICATED:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(detail.model_dump(mode="json"), status_code=status, headers=headers)


def _warded_error_response(error: WardedError) -> JSONResponse:
    return _error_response(error.to_detail(), error.http_status)


def _credentials(request: Request) -> tuple[Credentials, WardedError | None]:
    """The request's credentials, and the refusal when it carries none at all."""
    headers = {k.lower(): v for k, v in request.headers.items()}
    auth = headers.pop("authorization", None)
    bearer = auth[7:].strip() or None if auth and auth[:7].lower() == "bearer " else None
    credentials = Credentials(surface=Surface.REST, bearer_token=bearer, headers=headers)
    if bearer is None and _PROXY_SECRET_HEADER not in headers:
        return credentials, WardedError(
            ErrorCode.UNAUTHENTICATED, "Send 'Authorization: Bearer <token>' with every request."
        )
    return credentials, None


def _is_list(schema: dict[str, Any]) -> bool:
    options = [schema, *schema.get("anyOf", [])]
    return any(option.get("type") == "array" for option in options)


def _list_fields(model: type[BaseModel]) -> frozenset[str]:
    """Fields of a request model that take a list (repeatable query parameters)."""
    properties = model.model_json_schema(mode="validation").get("properties", {})
    return frozenset(name for name, schema in properties.items() if _is_list(schema))


def _query_arguments(request: Request, lists: frozenset[str], **path: Any) -> dict[str, Any]:
    args: dict[str, Any] = {}
    for key in request.query_params:
        values = request.query_params.getlist(key)
        args[key] = values if key in lists else values[-1]
    args.update(path)
    return args


def _query_parameters(model: type[BaseModel], path_fields: frozenset[str]) -> dict[str, Any]:
    """OpenAPI ``parameters`` for a GET tool: one parameter per request field, in the path
    when the route's path names it, else in the query."""
    schema = model.model_json_schema(mode="validation")
    defs = schema.get("$defs", {})
    required = set(schema.get("required", []))
    parameters: list[dict[str, Any]] = []
    for name, field in schema.get("properties", {}).items():
        in_path = name in path_fields
        parameter: dict[str, Any] = {
            "name": name,
            "in": "path" if in_path else "query",
            "required": in_path or name in required,
            "schema": _inline(field, defs),
        }
        if field.get("description"):
            parameter["description"] = field["description"]
        if _is_list(field):
            parameter.update(style="form", explode=True)
        parameters.append(parameter)
    return {"parameters": parameters}


def _inline(node: Any, defs: dict[str, Any]) -> Any:
    """Replace local ``$ref``s with their definitions (the contract models have no cycles),
    so a request schema is self-contained inside the OpenAPI document."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            target = _inline(defs[ref.removeprefix("#/$defs/")], defs)
            rest = {k: _inline(v, defs) for k, v in node.items() if k != "$ref"}
            return {**target, **rest}
        return {k: _inline(v, defs) for k, v in node.items() if k != "$defs"}
    if isinstance(node, list):
        return [_inline(v, defs) for v in node]
    return node


def _body_schema(model: type[BaseModel]) -> dict[str, Any]:
    schema = model.model_json_schema(mode="validation")
    inlined = _inline(schema, schema.get("$defs", {}))
    return {"requestBody": {"required": True, "content": {"application/json": {"schema": inlined}}}}


def create_app(app: Warded, *, prefix: str | None = None) -> FastAPI:
    """The REST API over ``app``. ``prefix`` defaults to ``server.rest_prefix``."""
    api = FastAPI(
        title="warded",
        summary="A governed semantic layer for AI agents.",
        version="1",
    )
    base = _prefix(app, prefix)

    @api.exception_handler(WardedError)
    async def _on_warded_error(request: Request, exc: WardedError) -> JSONResponse:
        return _warded_error_response(exc)

    def refuse(
        tool: str,
        credentials: Credentials,
        error: WardedError,
        arguments: dict[str, Any] | None = None,
    ) -> JSONResponse:
        """Audit a refusal made before the service ran, then answer with it."""
        try:
            app.refuse(tool, credentials, error, arguments)
        except WardedError as refused:
            error = refused  # now carries the query id of its audit record
        return _warded_error_response(error)

    @api.exception_handler(RequestValidationError)
    async def _on_bad_body(request: Request, exc: RequestValidationError) -> JSONResponse:
        route = request.scope.get("route")
        tool = str(getattr(route, "name", "") or request.url.path)
        credentials, missing = _credentials(request)
        error = missing or WardedError(
            ErrorCode.INVALID_REQUEST, "The request body must be a JSON object."
        )
        return await run_in_threadpool(refuse, tool, credentials, error)

    def run(tool: str, request: Request, arguments: dict[str, Any]) -> Response:
        credentials, missing = _credentials(request)
        if missing is not None:
            return refuse(tool, credentials, missing, arguments)
        try:
            result = app.call(tool, credentials, arguments)
        except WardedError:
            raise
        except Exception as exc:
            logger.error("tool %s failed outside the service frame: %s", tool, type(exc).__name__)
            logger.debug("tool %s failed outside the service frame", tool, exc_info=exc)
            raise WardedError(ErrorCode.INTERNAL_ERROR) from None
        # The service already returns a validated contract model: serialize it once
        # (``response_model`` stays on the route for the OpenAPI document only).
        return Response(content=result.model_dump_json(), media_type="application/json")

    def get_route(path: str, tool: str) -> None:
        request_model, response_model = TOOL_MODELS[tool]
        lists = _list_fields(request_model)
        path_fields = frozenset({"name"} if "{name" in path else set())

        def endpoint(request: Request) -> Any:
            return run(tool, request, _query_arguments(request, lists, **request.path_params))

        endpoint.__name__ = tool
        api.add_api_route(
            base + path,
            endpoint,
            methods=["GET"],
            response_model=response_model,
            summary=(request_model.__doc__ or tool).strip().splitlines()[0],
            operation_id=tool,
            openapi_extra=_query_parameters(request_model, path_fields),
        )

    def post_route(path: str, tool: str) -> None:
        request_model, response_model = TOOL_MODELS[tool]

        def endpoint(request: Request, body: dict[str, Any] = Body(...)) -> Any:  # noqa: B008
            return run(tool, request, body)

        endpoint.__name__ = tool
        api.add_api_route(
            base + path,
            endpoint,
            methods=["POST"],
            response_model=response_model,
            summary=(request_model.__doc__ or tool).strip().splitlines()[0],
            operation_id=tool,
            openapi_extra=_body_schema(request_model),
        )

    routes: list[tuple[Callable[[str, str], None], str, str]] = [
        (get_route, "/whoami", "whoami"),
        (get_route, "/namespace", "list_namespace"),
        (get_route, "/relations/{name:path}", "describe_relation"),
        (get_route, "/search", "search_glossary"),
        (post_route, "/query/semantic", "query_semantic"),
        (post_route, "/query/sql", "query_sql"),
        (post_route, "/explain/query", "explain_query"),
        (post_route, "/explain/grants", "explain_grants"),
        (get_route, "/audit/grants", "audit_grants"),
    ]
    for add, path, tool in routes:
        add(path, tool)

    @api.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @api.get("/readyz", include_in_schema=False)
    def readyz() -> JSONResponse:
        # No identity here: answer only whether the service is up. Source names, their
        # status and the config version are for authenticated callers and operators.
        health = getattr(app, "health", None)
        try:
            if callable(health):
                health()
        except Exception as exc:
            logger.error("readiness check failed: %s", type(exc).__name__)
            logger.debug("readiness check failed", exc_info=exc)
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return JSONResponse({"status": "ok"})

    return api
