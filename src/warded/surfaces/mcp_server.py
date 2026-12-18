"""MCP server on the official Python SDK v2 (``mcp.server.mcpserver.MCPServer``),
targeting protocol revision 2026-07-28 (stateless; no sessions). Owner: WP-6.

- Tools: exactly ``contracts.TOOL_MODELS``, registered in that order (deterministic
  ``tools/list``), each with ``inputSchema``/``outputSchema`` from the contract models
  and annotations ``readOnlyHint=True``, ``idempotentHint=True``,
  ``destructiveHint=False``, ``openWorldHint=False``. Tool descriptions come from the
  request models' docstrings.
- Tools are stateless: pagination state travels in signed cursors.
- Each tool is ``async`` and runs ``Warded.call`` in a worker thread
  (``anyio.to_thread.run_sync``) so slow queries never block the event loop.
- Identity: stdio uses the ``local_subject`` fixed at launch (needs
  ``identity.allow_local``); Streamable HTTP reads the bearer token per request (the
  SDK's ``TokenVerifier`` / ``get_access_token``, or the request headers). Arguments
  never carry identity.
- Streamable HTTP has warded's own gate in front of the SDK (security review 5, N1;
  ``build_http_app``): ``BodyLimit`` (413 above ``limits.max_request_bytes``, 431 above
  16 KiB of headers, closing the connection), then, for every request but the health
  check, the credentials in the headers (401 when they do not resolve; the body is only
  hashed for the audit record, never parsed) and a count of the body's JSON values (400
  above ``limits.max_request_values``). Only then does the SDK read and parse the
  request. The gate does not try to tell which paths the SDK serves as its endpoint: a
  path the two read differently would pass ungated (``/mcp%0A`` arrives as
  ``"/mcp\\n"``, which Starlette's ``^/mcp$`` still matches). A refusal of a request the
  SDK's endpoint route matches is audited (``tool`` is the endpoint's path, as the
  request was never read); every refusal is a JSON-RPC error with ``id`` null and the
  ``ErrorDetail`` as ``data``, which the SDK's client surfaces to the caller.
- Errors: a ``WardedError`` other than INTERNAL_ERROR becomes a tool result with
  ``isError: true``, ``structuredContent`` = ``ErrorDetail`` and a one-line text copy;
  INTERNAL_ERROR raises ``MCPError`` (JSON-RPC error channel).

SDK notes (mcp 2.3.0, checked against the installed source):

- Tools are registered as ``mcp.server.mcpserver.tools.Tool`` objects built here, not
  with ``@server.tool()``: the decorator derives the input schema from a function
  signature, while warded publishes the contract models' own schemas and validates
  arguments in ``Warded.call`` (so a bad argument is an INVALID_REQUEST ``ErrorDetail``,
  identical on every surface). The handler receives the raw arguments.
- The handler returns a ``CallToolResult`` directly; with an ``output_schema`` and no
  ``output_model`` the SDK publishes the schema and passes the result through.
- Request headers reach a tool through ``Context.headers`` (``None`` on stdio). The
  SDK's ``TokenVerifier`` path needs OAuth ``AuthSettings`` (issuer URL, resource
  server URL), which static tokens do not have, so warded reads ``Authorization``
  from the headers and verifies it in its own identity resolver.
"""

from __future__ import annotations

import importlib.metadata
import inspect
import json
import logging
from functools import partial
from typing import Any

import anyio.to_thread
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.tools import Tool
from mcp.server.mcpserver.utilities.func_metadata import ArgModelBase, FuncMetadata
from mcp.shared.exceptions import MCPError
from mcp_types import INTERNAL_ERROR, CallToolResult, TextContent, ToolAnnotations
from mcp_types import INVALID_REQUEST as JSONRPC_INVALID_REQUEST
from pydantic import BaseModel, ConfigDict
from starlette.datastructures import Headers
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Match, Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from warded.context import Credentials
from warded.contracts import TOOL_MODELS
from warded.errors import ErrorCode, WardedError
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

__all__ = ["TOOL_ANNOTATIONS", "build_http_app", "build_mcp_server", "run_http", "run_stdio"]

logger = logging.getLogger("warded.mcp")

TOOL_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    idempotent_hint=True,
    destructive_hint=False,
    open_world_hint=False,
)
"""Every warded tool reads only; none changes state or reaches outside the project."""

SERVER_INSTRUCTIONS = (
    "warded is a governed, read-only semantic layer. Start with whoami and list_namespace,"
    " prefer query_semantic when a metric exists, and use explain_grants when access is"
    " refused. Errors carry a stable code, a hint and visible candidates."
)


class _RawArguments(ArgModelBase):
    """Keeps the caller's arguments as sent; ``Warded.call`` validates them against the
    contract model so errors are ``ErrorDetail`` on every surface."""

    model_config = ConfigDict(extra="allow", arbitrary_types_allowed=True)

    def model_dump_one_level(self) -> dict[str, Any]:
        return {"arguments": dict(self.model_extra or {})}


def _credentials(ctx: Context[Any, Any], local_subject: str | None) -> Credentials:
    try:
        raw = ctx.headers
    except ValueError:  # no request context (direct in-process call)
        raw = None
    if raw is None:
        return Credentials(surface=Surface.MCP, local_subject=local_subject)
    headers = {str(k).lower(): str(v) for k, v in raw.items()}
    bearer: str | None = None
    auth = headers.pop("authorization", None)
    if auth is not None and auth[:7].lower() == "bearer ":
        bearer = auth[7:].strip() or None
    return Credentials(surface=Surface.MCP, bearer_token=bearer, headers=headers)


def _tool_result(model: BaseModel) -> CallToolResult:
    data = model.model_dump(mode="json")
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(data, ensure_ascii=False))],
        structured_content=data,
    )


def _error_result(error: WardedError) -> CallToolResult:
    detail = error.to_detail()
    text = f"{detail.code}: {detail.message}"
    if detail.hint:
        text += f" Hint: {detail.hint}"
    return CallToolResult(
        content=[TextContent(type="text", text=text)],
        structured_content=detail.model_dump(mode="json"),
        is_error=True,
    )


def _internal(query_id: str | None) -> MCPError:
    message = "Internal error. Nothing was returned."
    if query_id:
        message += f" Report query_id {query_id}."
    return MCPError(code=INTERNAL_ERROR, message=message, data={"query_id": query_id})


def _make_tool(app: Warded, name: str, local_subject: str | None) -> Tool:
    request_model, response_model = TOOL_MODELS[name]

    async def handler(arguments: dict[str, Any], ctx: Context[Any, Any]) -> CallToolResult:
        credentials = _credentials(ctx, local_subject)
        try:
            result = await anyio.to_thread.run_sync(partial(app.call, name, credentials, arguments))
        except WardedError as exc:
            if exc.code is ErrorCode.INTERNAL_ERROR:
                raise _internal(exc.query_id) from None
            return _error_result(exc)
        except Exception as exc:
            logger.error("tool %s failed outside the service frame: %s", name, type(exc).__name__)
            logger.debug("tool %s failed outside the service frame", name, exc_info=exc)
            raise _internal(None) from None
        return _tool_result(result)

    description = inspect.cleandoc(request_model.__doc__ or name)
    return Tool(
        fn=handler,
        name=name,
        title=name.replace("_", " ").capitalize(),
        description=description,
        parameters=request_model.model_json_schema(mode="validation"),
        fn_metadata=FuncMetadata(
            arg_model=_RawArguments,
            output_schema=response_model.model_json_schema(mode="serialization"),
        ),
        is_async=True,
        context_kwarg="ctx",
        annotations=TOOL_ANNOTATIONS,
    )


def build_mcp_server(app: Warded, *, local_subject: str | None = None) -> Any:
    """Return a configured ``MCPServer`` (typed ``Any`` so the SDK stays an import-time
    detail of this module)."""
    tools = [_make_tool(app, name, local_subject) for name in TOOL_MODELS]
    server: MCPServer[Any] = MCPServer(
        "warded",
        title="warded",
        description="A governed semantic layer for AI agents.",
        instructions=SERVER_INSTRUCTIONS,
        version=_version(),
        tools=tools,
        log_level="WARNING",
    )

    async def healthz(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    # Streamable HTTP only; unauthenticated, like REST /healthz (the decorator is untyped).
    server.custom_route("/healthz", methods=["GET"], include_in_schema=False)(healthz)
    return server


def _version() -> str:
    try:
        return importlib.metadata.version("warded")
    except importlib.metadata.PackageNotFoundError:  # running from a source tree
        return "0+unknown"


def run_stdio(app: Warded, *, local_subject: str) -> None:
    server = build_mcp_server(app, local_subject=local_subject)
    server.run("stdio")


def _route_path(scope: Scope) -> str:
    """The path Starlette routes a request on: its path less any ``root_path``."""
    path: str = scope["path"]
    root: str = scope.get("root_path", "")
    if not root or not path.startswith(root):
        return path
    rest = path[len(root) :]
    return rest if not rest or rest.startswith("/") else path


def _jsonrpc_error(error: WardedError, status: int) -> JSONResponse:
    """A refusal made before the SDK read the request, as a JSON-RPC error: ``id`` null,
    as the request was never read, and the ``ErrorDetail`` as ``data``."""
    detail = error.to_detail()
    internal = detail.code is ErrorCode.INTERNAL_ERROR
    body = {
        "jsonrpc": "2.0",
        "id": None,
        "error": {
            "code": INTERNAL_ERROR if internal else JSONRPC_INVALID_REQUEST,
            "message": f"{detail.code}: {detail.message}",
            "data": detail.model_dump(mode="json"),
        },
    }
    headers = {"WWW-Authenticate": "Bearer"} if detail.code is ErrorCode.UNAUTHENTICATED else None
    return JSONResponse(body, status_code=status, headers=headers)


_HEALTH = "/healthz"
"""The one path of the MCP application that needs no identity."""


class _Gate:
    """Pure ASGI, in front of the SDK's application: every HTTP request but the health
    check reaches the SDK only with credentials that resolve and a body of at most
    ``limits.max_request_values`` JSON values (see the module docstring). Fail closed:
    an unknown path is refused 401 before it is answered 404. Refusals of a request the
    SDK's endpoint route matches (``endpoint``, the router's own test) are audited, like
    REST's tool routes; others are not."""

    def __init__(self, sdk: ASGIApp, *, app: Warded, endpoint: Route, max_values: int) -> None:
        self.sdk = sdk
        self.app = app
        self.endpoint = endpoint
        self.max_values = max_values

    def audited(self, scope: Scope) -> bool:
        """True when the SDK would serve the request as its MCP endpoint."""
        return self.endpoint.matches(scope)[0] is not Match.NONE

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or _route_path(scope) == _HEALTH:
            await self.sdk(scope, receive, send)
            return
        request = Request(scope, receive)  # receive is BodyLimit's: 413 past the limit
        found, missing = credentials(request.headers, Surface.MCP)
        refusal = await anyio.to_thread.run_sync(admitted, self.app, found, missing)
        if refusal is not None:  # never parsed: hashed as it is read, for the audit
            fingerprint = await body_fingerprint(request.stream())
            answer = partial(self.refuse, scope, found, refusal, refusal.http_status, fingerprint)
            await (await anyio.to_thread.run_sync(answer))(scope, receive, send)
            return
        try:
            body = b"".join([chunk async for chunk in request.stream()])
        except ClientDisconnect:  # the client left before its body arrived: nobody to answer
            return
        if json_values(body, self.max_values) > self.max_values:
            too_many = too_many_values(self.max_values)
            answer = partial(self.refuse, scope, found, too_many, 400, body_digest(body))
            await (await anyio.to_thread.run_sync(answer))(scope, receive, send)
            return
        pending = [body]
        del body  # from here only the SDK holds the body

        async def replay() -> Message:
            if pending:
                return {"type": "http.request", "body": pending.pop(), "more_body": False}
            return await receive()

        await self.sdk(scope, replay, send)

    def refuse(
        self,
        scope: Scope,
        found: Credentials,
        error: WardedError,
        status: int,
        fingerprint: str | None = None,
    ) -> Response:
        """Audit a refusal of a request for the MCP endpoint, then answer any refusal."""
        if self.audited(scope):
            try:
                self.app.refuse(self.endpoint.path, found, error, fingerprint=fingerprint)
            except WardedError as refused:
                error = refused  # carries the query id (or INTERNAL_ERROR: audit failed)
        status = status if error.code is ErrorCode.INVALID_REQUEST else error.http_status
        return _jsonrpc_error(error, status)

    async def transport_refusal(self, scope: Scope, error: WardedError, status: int) -> Response:
        """``BodyLimit``'s 413 or 431, audited for the MCP endpoint."""
        found, _ = credentials(Headers(scope=scope), Surface.MCP)
        return await anyio.to_thread.run_sync(partial(self.refuse, scope, found, error, status))


def _endpoint_route(sdk: Any, path: str) -> Route:
    """The SDK application's route for the MCP endpoint."""
    for route in sdk.routes:
        if isinstance(route, Route) and route.path == path:
            return route
    raise RuntimeError(f"the MCP SDK's application has no route at {path!r}")


def build_http_app(app: Warded, *, host: str = "127.0.0.1", path: str = "/mcp") -> Any:
    """The Streamable HTTP application (``stateless_http=True``, ``json_response=True``)
    behind warded's gate (``_Gate`` inside ``BodyLimit``): nothing but the health check
    reaches the SDK without credentials that resolve, a body within
    ``limits.max_request_bytes`` and ``limits.max_request_values``, and headers within
    16 KiB. The SDK's own body limit is set to the same size, behind ours."""
    limits = app.config.project.limits
    sdk = build_mcp_server(app).streamable_http_app(
        streamable_http_path=path,
        json_response=True,
        stateless_http=True,
        host=host,
        max_request_body_size=limits.request_body_limit,
    )
    gate = _Gate(
        sdk, app=app, endpoint=_endpoint_route(sdk, path), max_values=limits.max_request_values
    )
    return BodyLimit(gate, max_bytes=limits.request_body_limit, refusal=gate.transport_refusal)


def run_http(app: Warded, *, host: str, port: int, path: str = "/mcp") -> None:
    """Serve ``build_http_app`` with the HTTP limits of ``warded.surfaces.serving``."""
    from warded.surfaces.serving import serve

    http_app = build_http_app(app, host=host, path=path)
    serve(http_app, host=host, port=port, server=app.config.project.server, log_level="warning")
