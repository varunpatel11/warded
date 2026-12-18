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
from pydantic import BaseModel, ConfigDict
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from warded.context import Credentials
from warded.contracts import TOOL_MODELS
from warded.errors import ErrorCode, WardedError
from warded.service import Warded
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


def build_http_app(app: Warded, *, host: str = "127.0.0.1", path: str = "/mcp") -> Any:
    """The Streamable HTTP application (``stateless_http=True``, ``json_response=True``).
    A request body over ``limits.max_request_bytes`` gets 413 from the SDK's own body
    limit before it is parsed."""
    server = build_mcp_server(app)
    return server.streamable_http_app(
        streamable_http_path=path,
        json_response=True,
        stateless_http=True,
        host=host,
        max_request_body_size=app.config.project.limits.request_body_limit,
    )


def run_http(app: Warded, *, host: str, port: int, path: str = "/mcp") -> None:
    """Serve ``build_http_app`` with the HTTP limits of ``warded.surfaces.serving``."""
    from warded.surfaces.serving import serve

    http_app = build_http_app(app, host=host, path=path)
    serve(http_app, host=host, port=port, server=app.config.project.server, log_level="warning")
