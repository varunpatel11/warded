"""HTTP serving shared by the REST API and MCP over Streamable HTTP. Owner: WP-6.

What one HTTP request can make the server hold, before and after its caller is known
(security reviews 4 and 5):

- **Request line and headers.** uvicorn runs the h11 parser, which answers 400 when the
  request line and headers are still incomplete after ``MAX_HEADER_BYTES`` (16 KiB).
  h11 checks only a head that is still incomplete, so one that arrives whole in a single
  read of the socket (up to 256 KiB, the event loop's read size) gets past it;
  ``BodyLimit`` then refuses any head over 16 KiB with 431 before routing.
- **Body size.** ``BodyLimit`` refuses a request body larger than
  ``limits.max_request_bytes`` with 413 before it is read: at once when
  ``Content-Length`` declares it, without reading a byte of it; otherwise (chunked
  transfer encoding) the body is counted while the application reads it, and reading
  stops at the first chunk past the limit. The answer closes the connection, so the rest
  is never read. A client still sending at that moment may see the connection reset
  before it reads the 413: TCP resets a connection that is closed with unread data.
- **Identity before any parsing.** Each surface decides from the headers alone whether
  the caller is known (``credentials``, ``admitted``). The body of a request without
  valid credentials is never parsed or tokenized: it is read in chunks, within the size
  limit, only to hash it for the audit record (``body_fingerprint``, ``sha256-body:``).
- **Parse amplification.** A known caller's body is counted before it is parsed
  (``json_values``), and one with more than ``limits.max_request_values`` values is
  refused (INVALID_REQUEST). Parsed JSON takes up to about 128 bytes per value plus up
  to four bytes per byte of text, so a 1 MiB body within the default 10,000 values
  parses to at most about 5 MiB, and REST also holds the decoded text while it parses
  (about 9 MiB at the peak); uncounted, 1 MiB of empty lists parsed to 25 MB.
- **Connections.** ``serve`` sets uvicorn's ``limit_concurrency`` to
  ``server.max_connections``. uvicorn counts open connections, idle keep-alive ones
  included, and requests in progress, and answers 503 to a request beyond either.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import TYPE_CHECKING, Final

from starlette.datastructures import Headers
from starlette.requests import ClientDisconnect
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from warded.config.models import ServerConfig
from warded.context import Credentials
from warded.errors import ErrorCode, WardedError
from warded.types import Surface

if TYPE_CHECKING:
    from warded.service import Warded

__all__ = [
    "BODY_FINGERPRINT",
    "MAX_HEADER_BYTES",
    "BodyLimit",
    "BodyTooLargeError",
    "admitted",
    "body_digest",
    "body_fingerprint",
    "credentials",
    "declared_length",
    "head_bytes",
    "head_too_large",
    "json_values",
    "serve",
    "too_large",
    "too_many_values",
]

logger = logging.getLogger("warded.http")

MAX_HEADER_BYTES: Final = 16 * 1024
"""Most bytes of request line and headers a request may have (uvicorn's h11 default)."""

BODY_FINGERPRINT: Final = "sha256-body:"
"""Prefix of the audit fingerprint of a request body that was never parsed."""

_PROXY_SECRET_HEADER: Final = "x-warded-proxy-secret"  # noqa: S105 - a header name

Refusal = Callable[[Scope, WardedError, int], Awaitable[Response]]
"""Builds the answer to a request ``BodyLimit`` refuses, and audits it where the surface
audits: the request's scope, the error and the HTTP status (413 or 431)."""


class BodyTooLargeError(Exception):
    """A request body passed the size limit while it was being read."""


# =========================================================================== limits


def declared_length(scope: Scope) -> int | None:
    """The request's ``Content-Length``, or None when it has none. The HTTP parser has
    already refused a malformed one; anything else is treated as undeclared, so its bytes
    are counted as they are read."""
    value = Headers(scope=scope).get("content-length")
    if value is None or not value.isdigit():
        return None
    return int(value)


def head_bytes(scope: Scope) -> int:
    """About how many bytes the request line and headers took: the method and target,
    and each header's name and value with its four bytes of separator and line end."""
    target = len(scope.get("raw_path") or b"") + len(scope.get("query_string") or b"")
    size = len(scope.get("method", "")) + target + 12  # " HTTP/1.1" and two line ends
    for name, value in scope.get("headers", ()):
        size += len(name) + len(value) + 4
    return size


def too_large(limit: int) -> WardedError:
    return WardedError(
        ErrorCode.INVALID_REQUEST,
        f"The request body is larger than {limit} bytes (limits.max_request_bytes).",
        hint="Send shorter SQL or fewer filters; page with next_cursor instead of raising limits.",
        details={"limit": "max_request_bytes", "max_request_bytes": limit},
    )


def head_too_large() -> WardedError:
    return WardedError(
        ErrorCode.INVALID_REQUEST,
        f"The request line and headers are longer than {MAX_HEADER_BYTES} bytes.",
        hint="Send shorter headers.",
        details={"limit": "max_header_bytes", "max_header_bytes": MAX_HEADER_BYTES},
    )


def too_many_values(limit: int) -> WardedError:
    return WardedError(
        ErrorCode.INVALID_REQUEST,
        f"The request body holds more than {limit} JSON values (limits.max_request_values).",
        hint="Send fewer filter values or arguments: an array element counts one value, an"
        " object member two.",
        details={"limit": "max_request_values", "max_request_values": limit},
    )


class BodyLimit:
    """Pure ASGI middleware: refuse a request whose line and headers are longer than
    ``MAX_HEADER_BYTES`` (431), or whose body is larger than ``max_bytes`` (413), with the
    response ``refusal`` builds, before the application reads the body; every such answer
    closes the connection (see the module docstring)."""

    def __init__(self, app: ASGIApp, *, max_bytes: int, refusal: Refusal) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.refusal = refusal

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if head_bytes(scope) > MAX_HEADER_BYTES:
            await self._refuse(scope, receive, send, head_too_large(), 431)
            return
        declared = declared_length(scope)
        if declared is not None and declared > self.max_bytes:
            await self._refuse(scope, receive, send, too_large(self.max_bytes), 413)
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
            await self._refuse(scope, receive, send, too_large(self.max_bytes), 413)

    async def _refuse(
        self, scope: Scope, receive: Receive, send: Send, error: WardedError, status: int
    ) -> None:
        response = await self.refusal(scope, error, status)
        response.headers["Connection"] = "close"  # the rest of the request is never read
        await response(scope, receive, send)


# =========================================================================== identity


def credentials(
    headers: Mapping[str, str], surface: Surface
) -> tuple[Credentials, WardedError | None]:
    """The credentials in a request's headers, and the refusal when it carries none at all
    (neither a bearer token nor the trusted proxy's secret)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    auth = lowered.pop("authorization", None)
    bearer = auth[7:].strip() or None if auth and auth[:7].lower() == "bearer " else None
    found = Credentials(surface=surface, bearer_token=bearer, headers=lowered)
    if bearer is None and _PROXY_SECRET_HEADER not in lowered:
        return found, WardedError(
            ErrorCode.UNAUTHENTICATED, "Send 'Authorization: Bearer <token>' with every request."
        )
    return found, None


def admitted(app: Warded, found: Credentials, missing: WardedError | None) -> WardedError | None:
    """None when the credentials resolve to a principal, else the refusal: decided from
    the headers alone, before any body is read."""
    if missing is not None:
        return missing
    try:
        app.authenticate(found)
    except WardedError as exc:
        return exc
    except Exception as exc:
        logger.error("identity resolution failed: %s", type(exc).__name__)
        logger.debug("identity resolution failed", exc_info=exc)
        return WardedError(ErrorCode.INTERNAL_ERROR)
    return None


async def body_fingerprint(chunks: AsyncIterator[bytes]) -> str | None:
    """``sha256-body:`` and the SHA-256 of a request body, hashed chunk by chunk as it is
    read: the body is never held whole, parsed or tokenized. None when the body is empty
    or the client left before sending all of it. ``BodyTooLargeError`` (``BodyLimit``)
    propagates."""
    digest = hashlib.sha256()
    size = 0
    try:
        async for chunk in chunks:
            digest.update(chunk)
            size += len(chunk)
    except ClientDisconnect:
        return None
    return BODY_FINGERPRINT + digest.hexdigest() if size else None


def body_digest(raw: bytes) -> str | None:
    """``body_fingerprint`` of a body that was read whole but not parsed."""
    return BODY_FINGERPRINT + hashlib.sha256(raw).hexdigest() if raw else None


# =========================================================================== JSON values

_STRUCTURE: Final = frozenset(b'"[{,:')
_OTHER_BYTES: Final = bytes(b for b in range(256) if b not in _STRUCTURE)
_TOKEN: Final = re.compile(rb'"[^"]*"|[^"]+|"')
"""In the skeleton: a string, a run of structure outside strings, or the quote that
opens a string with no end."""
_QUOTE: Final = ord('"')


def json_values(raw: bytes, limit: int | None = None) -> int:
    """How many values the JSON text ``raw`` (UTF-8) holds, counted on its bytes without
    parsing it: the ``[``, ``{``, ``,`` and ``:`` outside strings. Every array element,
    object member and nested array or object adds at least one, so the count bounds what
    ``json.loads`` (or any JSON parser) builds from ``raw``, and stops where a parser
    would stop: at a string that never ends, or two strings in a row.

    Linear in ``raw``, with at most three copies of it at once. Escaped backslashes and
    quotes never end a string, so they are dropped first; in UTF-8 these bytes stand only
    for themselves. Then every byte but quotes and the four structural ones is dropped,
    and what remains alternates between strings and structure. Counting stops once it
    passes ``limit``, so the loop runs at most about twice ``limit`` times."""
    skeleton = raw.replace(b"\\\\", b"").replace(b'\\"', b"").translate(None, _OTHER_BYTES)
    values = strings = 0
    for match in _TOKEN.finditer(skeleton):
        token = match.group()
        if token[0] != _QUOTE:
            values += len(token)
            if limit is not None and values > limit:
                break
        elif len(token) == 1 or strings > values:  # never ends, or follows another string
            break
        else:
            strings += 1
    return values


# =========================================================================== serving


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
