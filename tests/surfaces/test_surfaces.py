"""Surfaces are thin and behave the same: MCP, REST and CLI over the real service."""

from __future__ import annotations

import anyio
from typer.testing import CliRunner

from warded.audit.sinks import MemorySink
from warded.contracts import TOOL_MODELS
from warded.service import Warded
from warded.surfaces.cli import app as cli_app


def test_cli_help_lists_every_command() -> None:
    result = CliRunner().invoke(cli_app, ["--help"])
    assert result.exit_code == 0
    for command in ["check", "ls", "describe", "sql", "semantic", "explain", "grants", "serve"]:
        assert command in result.output


def test_mcp_lists_tools_in_contract_order_with_read_only_hints(
    demo_app: tuple[Warded, MemorySink],
) -> None:
    from warded.surfaces.mcp_server import build_mcp_server

    server = build_mcp_server(demo_app[0], local_subject="ana")
    tools = anyio.run(server.list_tools)  # the SDK's public listing API (tools/list)
    assert [t.name for t in tools] == list(TOOL_MODELS)
    assert all(t.annotations.read_only_hint for t in tools)


def test_rest_requires_bearer_token(demo_app: tuple[Warded, MemorySink]) -> None:
    from fastapi.testclient import TestClient

    from warded.surfaces.rest import create_app

    app, sink = demo_app
    client = TestClient(create_app(app))
    assert client.get("/healthz").status_code == 200
    response = client.get("/v1/whoami")
    assert response.status_code == 401
    assert response.json()["code"] == "UNAUTHENTICATED"
    (event,) = sink.events  # refused at the transport, and still audited
    assert (event.tool, event.surface, event.outcome) == ("whoami", "rest", "denied")
    assert event.error_code == "UNAUTHENTICATED" and event.principal is None
    assert response.json()["query_id"] == event.query_id
