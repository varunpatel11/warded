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
"""

from __future__ import annotations

from typing import Any

from warded.service import Warded

__all__ = ["build_mcp_server", "run_http", "run_stdio"]


def build_mcp_server(app: Warded, *, local_subject: str | None = None) -> Any:
    """Return a configured ``MCPServer`` (typed ``Any`` so the SDK stays an import-time
    detail of this module)."""
    raise NotImplementedError("WP-6: build_mcp_server")


def run_stdio(app: Warded, *, local_subject: str) -> None:
    raise NotImplementedError("WP-6: run_stdio")


def run_http(app: Warded, *, host: str, port: int, path: str = "/mcp") -> None:
    """Streamable HTTP, ``stateless_http=True``, ``json_response=True``."""
    raise NotImplementedError("WP-6: run_http")
