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
SOURCE_UNAVAILABLE. GET endpoints are sync ``def``, so FastAPI runs them in its
threadpool; POST endpoints read the body on the event loop and run the service in the
threadpool.

Arguments are validated by ``Warded.call`` against the contract models (not by FastAPI),
so a bad argument is the same INVALID_REQUEST ``ErrorDetail`` as on MCP and the CLI.
Request bodies are therefore declared as JSON objects whose OpenAPI schema is the
contract model's. GET tools take the fields of their request model as query parameters
(listed in the OpenAPI document); a list field (``kinds`` of ``search_glossary``) may be
repeated, every other parameter takes its last value, and an unknown parameter is
INVALID_REQUEST like any unknown argument.

Requests (security reviews 4 and 5; ``warded.surfaces.serving``): ``BodyLimit`` refuses
a request line with headers over 16 KiB (431) and a body larger than
``limits.max_request_bytes`` (413) before the body is read, and closes the connection.
Credentials are checked from the headers before the body is read: a request without
credentials, or with credentials that do not resolve, is UNAUTHENTICATED whatever its
body holds, and its body is never parsed or tokenized. It is read in chunks, never past
the limit, only to hash it for the audit record (``sha256-body:``). A known caller's
body is counted before it is parsed (``json_values``): more than
``limits.max_request_values`` values is INVALID_REQUEST. Bodies are parsed as UTF-8 only
(RFC 8259), on the event loop: ``json.loads`` holds the GIL however it is called, the
event loop parses one body at a time, and the count bounds each parse.

Every request that reaches a tool route is audited, including those refused before the
service runs: a body over the limit (INVALID_REQUEST with HTTP 413 and
``details.limit = "max_request_bytes"``; no fingerprint, as the body was not read) or
headers over the limit (431), no or unknown credentials (UNAUTHENTICATED), a body that is
not a JSON object or holds too many values (INVALID_REQUEST). A body that was read but
not parsed is fingerprinted from its bytes (``sha256-body:``). A refused request's query
parameters are never made into arguments or recorded; FastAPI itself splits the query
string into ``request.query_params`` before any route runs (within the 16 KiB limit on
request line and headers).

``/healthz`` and ``/readyz`` need no identity, so they answer only whether the service is
up: no source names, statuses or config version. Authenticated callers see the sources
they may discover with ``list_namespace``; operators run ``warded check``.
"""

from __future__ import annotations

import json
import logging
import math
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.requests import ClientDisconnect
from starlette.routing import Match
from starlette.types import Scope

from warded.config.models import LimitsConfig
from warded.context import Credentials
from warded.contracts import TOOL_MODELS
from warded.errors import ErrorCode, ErrorDetail, WardedError
from warded.service import Warded
from warded.surfaces.serving import (
    BodyLimit,
    admitted,
    body_digest,
    body_fingerprint,
    credentials,
    json_values,
    too_many_values,
)
from warded.types import Surface

__all__ = ["create_app"]

logger = logging.getLogger("warded.rest")

_RETRY_CODES = frozenset({ErrorCode.BUSY, ErrorCode.SOURCE_UNAVAILABLE})
_DEFAULTS = LimitsConfig()  # an app without a configuration (tests, embedding)
_UTF8 = frozenset({"utf-8", "utf-8-sig"})


def _prefix(app: Warded, prefix: str | None) -> str:
    if prefix is None:
        config = getattr(app, "config", None)
        prefix = config.project.server.rest_prefix if config is not None else "/v1"
    prefix = "/" + prefix.strip("/")
    return "" if prefix == "/" else prefix


def _limits(app: Warded) -> LimitsConfig:
    config = getattr(app, "config", None)
    return config.project.limits if config is not None else _DEFAULTS


def _not_an_object() -> WardedError:
    return WardedError(ErrorCode.INVALID_REQUEST, "The request body must be a JSON object.")


def _json_arguments(raw: bytes, content_type: str | None, max_values: int) -> dict[str, Any]:
    """The body as a JSON object; INVALID_REQUEST when it is not one or holds more than
    ``max_values`` values. As FastAPI reads bodies: JSON when no content type is given or
    it is ``application/json`` or ``application/*+json``. The body is counted before it is
    parsed, and parsed only as UTF-8, the encoding ``json_values`` reads (``json.loads``
    would also decode UTF-16 and UTF-32)."""
    if content_type:
        media = content_type.split(";", 1)[0].strip().lower()
        if media != "application/json" and not (
            media.startswith("application/") and media.endswith("+json")
        ):
            raise _not_an_object()
    if json_values(raw, max_values) > max_values:
        raise too_many_values(max_values)
    encoding = json.detect_encoding(raw)
    if encoding not in _UTF8:
        raise _not_an_object()
    try:
        value = json.loads(raw.decode(encoding, "surrogatepass"))
    except (ValueError, RecursionError):  # not JSON, not UTF-8, or nested past the parser
        raise _not_an_object() from None
    if not isinstance(value, dict):
        raise _not_an_object()
    return value


def _error_response(detail: ErrorDetail, status: int) -> JSONResponse:
    headers: dict[str, str] = {}
    if detail.code in _RETRY_CODES:
        headers["Retry-After"] = str(max(1, math.ceil(detail.retry_after_s or 1.0)))
    if detail.code is ErrorCode.UNAUTHENTICATED:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(detail.model_dump(mode="json"), status_code=status, headers=headers)


def _warded_error_response(error: WardedError) -> JSONResponse:
    return _error_response(error.to_detail(), error.http_status)


def _credentials(headers: Headers) -> tuple[Credentials, WardedError | None]:
    """The request's credentials, and the refusal when it carries none at all."""
    return credentials(headers, Surface.REST)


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
    limits = _limits(app)
    max_bytes, max_values = limits.request_body_limit, limits.max_request_values

    @api.exception_handler(WardedError)
    async def _on_warded_error(request: Request, exc: WardedError) -> JSONResponse:
        return _warded_error_response(exc)

    def refuse(
        tool: str,
        found: Credentials,
        error: WardedError,
        arguments: dict[str, Any] | None = None,
        fingerprint: str | None = None,
    ) -> JSONResponse:
        """Audit a refusal made before the service ran, then answer with it."""
        try:
            app.refuse(tool, found, error, arguments, fingerprint=fingerprint)
        except WardedError as refused:
            error = refused  # now carries the query id of its audit record
        return _warded_error_response(error)

    def refuse_at_transport(
        tool: str | None, found: Credentials, error: WardedError, status: int
    ) -> JSONResponse:
        """413 or 431 from ``BodyLimit``, audited when the request was for a tool."""
        if tool is not None:
            try:
                app.refuse(tool, found, error)
            except WardedError as refused:
                error = refused  # carries the query id (or INTERNAL_ERROR: audit failed)
        status = status if error.code is ErrorCode.INVALID_REQUEST else error.http_status
        return _error_response(error.to_detail(), status)

    def tool_of(scope: Scope) -> str | None:
        """The tool a request is for, before routing (the body limit runs first)."""
        for route in api.router.routes:
            match, _ = route.matches(scope)
            if match is Match.FULL:
                name = getattr(route, "name", None)
                return name if name in TOOL_MODELS else None
        return None

    async def transport_refusal(scope: Scope, error: WardedError, status: int) -> Response:
        found, _ = _credentials(Headers(scope=scope))
        return await run_in_threadpool(refuse_at_transport, tool_of(scope), found, error, status)

    api.add_middleware(BodyLimit, max_bytes=max_bytes, refusal=transport_refusal)

    @api.exception_handler(RequestValidationError)
    async def _on_bad_body(request: Request, exc: RequestValidationError) -> JSONResponse:
        route = request.scope.get("route")
        tool = str(getattr(route, "name", "") or request.url.path)
        found, missing = _credentials(request.headers)
        return await run_in_threadpool(refuse, tool, found, missing or _not_an_object())

    def run(tool: str, credentials: Credentials, arguments: dict[str, Any]) -> Response:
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
            found, missing = _credentials(request.headers)
            refusal = admitted(app, found, missing)
            if refusal is not None:  # its query parameters are never used or recorded
                return refuse(tool, found, refusal)
            return run(tool, found, _query_arguments(request, lists, **request.path_params))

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

        async def endpoint(request: Request) -> Any:
            # BodyLimit answers 413 for any read below that passes max_request_bytes.
            found, missing = _credentials(request.headers)
            refusal = await run_in_threadpool(admitted, app, found, missing)
            if refusal is not None:  # never parsed: hashed as it is read, for the audit
                fingerprint = await body_fingerprint(request.stream())
                return await run_in_threadpool(refuse, tool, found, refusal, None, fingerprint)
            try:
                raw = b"".join([chunk async for chunk in request.stream()])
            except ClientDisconnect:  # the client left before its body arrived
                return Response(status_code=400)  # nobody reads it
            try:
                arguments = _json_arguments(raw, request.headers.get("content-type"), max_values)
            except WardedError as error:
                digest = body_digest(raw)
                return await run_in_threadpool(refuse, tool, found, error, None, digest)
            del raw  # the call needs only its arguments
            return await run_in_threadpool(run, tool, found, arguments)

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
