"""HTTP serving shared by the REST API and MCP over Streamable HTTP. Owner: WP-6.

Two things bound what one HTTP request can make the server hold before anyone is
authenticated (security review 4, M1):

- ``BodyLimit`` (REST): a request body larger than ``limits.max_request_bytes`` is
  refused with 413 before it is read. A declared ``Content-Length`` above the limit is
  refused at once, without reading a byte of the body; a body without one (chunked
  transfer encoding) is counted while the application reads it, and reading stops at the
  first chunk past the limit. The 413 response closes the connection, so the rest of the
  body is never read. MCP over HTTP gets the same limit from the SDK's own middleware
  (``max_request_body_size``).
- ``serve``: uvicorn with the h11 parser, whose ``h11_max_incomplete_event_size`` bounds
  the request line and headers (``MAX_HEADER_BYTES``), and ``limit_concurrency`` set to
  ``server.max_connections``, so at most that many requests are read at once (503
  beyond it). Request bodies in flight therefore hold at most about
  ``max_connections`` x ``max_request_bytes`` (64 MiB with the defaults).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Final

from starlette.datastructures import Headers
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from warded.config.models import ServerConfig

__all__ = ["MAX_HEADER_BYTES", "BodyLimit", "BodyTooLargeError", "declared_length", "serve"]

MAX_HEADER_BYTES: Final = 16 * 1024
"""Most bytes of request line and headers the h11 parser buffers (uvicorn's default)."""

Refusal = Callable[[Scope], Awaitable[Response]]
"""Builds the 413 answer for a request (and audits it, for a tool route)."""


class BodyTooLargeError(Exception):
    """A request body passed the size limit while it was being read."""


def declared_length(scope: Scope) -> int | None:
    """The request's ``Content-Length``, or None when it has none. The HTTP parser has
    already refused a malformed one; anything else is treated as undeclared, so its bytes
    are counted as they are read."""
    value = Headers(scope=scope).get("content-length")
    if value is None or not value.isdigit():
        return None
    return int(value)


class BodyLimit:
    """Pure ASGI middleware: refuse a request body larger than ``max_bytes`` with the
    response ``refusal`` builds, before the application reads it (see the module
    docstring)."""

    def __init__(self, app: ASGIApp, *, max_bytes: int, refusal: Refusal) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.refusal = refusal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await (await self.refusal(scope))(scope, receive, send)
            return
        received = 0
        started = False

        async def counted() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLargeError
            return message

        async def tracked(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, counted, tracked)
        except BodyTooLargeError:
            if started:  # the application answered before it read too much
                raise
            await (await self.refusal(scope))(scope, receive, send)


def serve(app: ASGIApp, *, host: str, port: int, server: ServerConfig, log_level: str) -> None:
    """Run ``app`` with uvicorn and the limits in the module docstring."""
    import uvicorn

    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level=log_level,
        http="h11",  # bounded headers whichever HTTP parsers are installed
        h11_max_incomplete_event_size=MAX_HEADER_BYTES,
        limit_concurrency=server.max_connections,
    )
