"""Surfaces are thin and behave the same. CLI help works today; the rest is WP-6."""

from __future__ import annotations

from typing import Any

import anyio
from pydantic import BaseModel
from typer.testing import CliRunner

from warded.contracts import TOOL_MODELS
from warded.surfaces.cli import app as cli_app


def test_cli_help_lists_every_command() -> None:
    result = CliRunner().invoke(cli_app, ["--help"])
    assert result.exit_code == 0
    for command in ["check", "ls", "describe", "sql", "semantic", "explain", "grants", "serve"]:
        assert command in result.output


class FakeWarded:
    """Stands in for ``Warded`` so surface tests do not need the demo databases."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, tool: str, credentials: object, arguments: dict[str, Any]) -> BaseModel:
        self.calls.append((tool, dict(arguments)))
        raise NotImplementedError("fake")


def test_mcp_lists_tools_in_contract_order_with_read_only_hints() -> None:
    from warded.surfaces.mcp_server import build_mcp_server

    server = build_mcp_server(FakeWarded(), local_subject="ana")  # type: ignore[arg-type]
    tools = anyio.run(server.list_tools)  # the SDK's public listing API (tools/list)
    assert [t.name for t in tools] == list(TOOL_MODELS)
    assert all(t.annotations.read_only_hint for t in tools)


def test_rest_requires_bearer_token() -> None:
    from fastapi.testclient import TestClient

    from warded.surfaces.rest import create_app

    client = TestClient(create_app(FakeWarded()))  # type: ignore[arg-type]
    assert client.get("/healthz").status_code == 200
    response = client.get("/v1/whoami")
    assert response.status_code == 401
    assert response.json()["code"] == "UNAUTHENTICATED"
