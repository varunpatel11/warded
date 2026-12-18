"""WP-6: MCP, REST and CLI adapters over the real ``Warded`` service on the demo project.

Each test drives a surface end to end and reads the audit record to see what the surface
sent (surface, subject, auth method). Failures the real service cannot produce on demand
(a crash outside the call frame, a full concurrency budget) are injected at the service
boundary with ``monkeypatch``; everything else is real.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolResult
from typer.testing import CliRunner

from support.project import DEMO_TOKENS
from tests_paths import DEMO_DIR
from warded.audit.sinks import MemorySink
from warded.config.models import TrustedHeaderConfig
from warded.context import CallContext
from warded.contracts import TOOL_MODELS
from warded.errors import ErrorCode, WardedError
from warded.ir import Plan, RawResult
from warded.service import Warded
from warded.surfaces import cli
from warded.surfaces.mcp_server import TOOL_ANNOTATIONS, build_http_app, build_mcp_server
from warded.surfaces.rest import create_app
from warded.types import AuthMethod, Surface

DemoApp = tuple[Warded, MemorySink]
MakeDemoApp = Callable[..., DemoApp]
DEMO_CONFIG = str(DEMO_DIR / "warded.yaml")


def bearer(subject: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {DEMO_TOKENS[subject]}"}


# ---------------------------------------------------------------- MCP


def call_mcp(
    app: Warded, tool: str, arguments: dict[str, Any], *, local_subject: str = "ana"
) -> CallToolResult:
    server = build_mcp_server(app, local_subject=local_subject)

    async def go() -> CallToolResult | MCPError:
        async with Client(server) as client:
            try:
                return await client.call_tool(tool, arguments)
            except MCPError as exc:  # raise outside the client's task group
                return exc

    result = anyio.run(go)
    if isinstance(result, MCPError):
        raise result
    return result


def test_mcp_tools_publish_contract_schemas_and_hints(demo_app: DemoApp) -> None:
    server = build_mcp_server(demo_app[0], local_subject="ana")
    tools = anyio.run(server.list_tools)
    for tool in tools:
        request, response = TOOL_MODELS[tool.name]
        assert tool.input_schema == request.model_json_schema(mode="validation")
        assert tool.output_schema == response.model_json_schema(mode="serialization")
        assert tool.annotations == TOOL_ANNOTATIONS
        assert tool.description == inspect.cleandoc(request.__doc__ or "")
    hints = TOOL_ANNOTATIONS.model_dump(by_alias=True, exclude_none=True)
    assert hints == {
        "readOnlyHint": True,
        "idempotentHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    }


def test_mcp_call_returns_structured_content_with_local_identity(demo_app: DemoApp) -> None:
    app, sink = demo_app
    result = call_mcp(
        app,
        "query_sql",
        {"sql": "SELECT email FROM customers ORDER BY id LIMIT 2", "source": "shop"},
    )
    assert not result.is_error and result.structured_content is not None
    assert result.structured_content["rows"] == [["***"], ["***"]]
    assert result.structured_content["annotations"]["masked_columns"] == ["email"]
    assert json.loads(result.content[0].text) == result.structured_content  # type: ignore[union-attr]
    (event,) = sink.events
    assert event.surface is Surface.MCP and event.tool == "query_sql"
    assert event.principal is not None and event.principal.subject == "ana"
    assert event.principal.auth_method is AuthMethod.LOCAL


def test_mcp_caller_errors_are_tool_results(demo_app: DemoApp) -> None:
    app, sink = demo_app
    result = call_mcp(app, "query_sql", {"sql": "SELECT unit_cost FROM products", "source": "shop"})
    assert result.is_error and result.structured_content is not None
    assert result.structured_content["code"] == "COLUMN_DENIED"
    assert result.structured_content["query_id"] == sink.events[-1].query_id
    assert result.content[0].text.startswith("COLUMN_DENIED: ")  # type: ignore[union-attr]


class ExplodingExecutor:
    """Fault injection: a driver failure with a secret in its message."""

    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        raise RuntimeError("password=secret in a driver message")


def test_mcp_internal_errors_use_the_protocol_error_channel(
    make_demo_app: MakeDemoApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sink = make_demo_app(components={"executor": ExplodingExecutor()})
    with pytest.raises(MCPError) as exc:
        call_mcp(app, "query_sql", {"sql": "SELECT id FROM orders", "source": "shop"})
    assert exc.value.code == -32603 and "secret" not in exc.value.message
    assert exc.value.data == {"query_id": sink.events[-1].query_id}

    def crash(*args: object) -> None:  # a fault outside the service's call frame
        raise RuntimeError("secret")

    monkeypatch.setattr(app, "call", crash)
    with pytest.raises(MCPError) as outside:
        call_mcp(app, "whoami", {})
    assert outside.value.code == -32603 and "secret" not in outside.value.message


def test_mcp_streamable_http_reads_the_bearer_token_per_request(demo_app: DemoApp) -> None:
    app, sink = demo_app
    server = build_mcp_server(app)
    # The SDK's own application, without the gate build_http_app puts in front of it: each
    # tool call still resolves the caller's token itself.
    http = server.streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True
    )
    headers = {
        **bearer("mo"),
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
    }
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "whoami", "arguments": {}},
    }
    with TestClient(http, base_url="http://127.0.0.1:8790") as client:
        assert client.get("/healthz").status_code == 200
        response = client.post("/mcp", json=call, headers=headers)
        anonymous = client.post("/mcp", json=call, headers={**headers, "Authorization": ""})
    assert response.status_code == 200
    assert response.json()["result"]["structuredContent"]["subject"] == "mo"
    assert anonymous.json()["result"]["structuredContent"]["code"] == "UNAUTHENTICATED"
    ok = sink.events[0]
    assert ok.surface is Surface.MCP and ok.principal is not None
    assert ok.principal.auth_method is AuthMethod.STATIC_TOKEN


def test_mcp_http_gate_admits_the_trusted_proxy_identity(make_demo_app: MakeDemoApp) -> None:
    proxy = TrustedHeaderConfig(
        enabled=True, subject_header="X-Forwarded-User", shared_secret_env="WARDED_PROXY_SECRET"
    )
    app, sink = make_demo_app(
        environ={"WARDED_PROXY_SECRET": "s3cret"}, identity={"trusted_header": proxy}
    )
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
        "X-Forwarded-User": "mo",
    }
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "whoami", "arguments": {}},
    }
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        me = client.post("/mcp", json=call, headers={**headers, "X-Warded-Proxy-Secret": "s3cret"})
        forged = client.post("/mcp", json=call, headers={**headers, "X-Warded-Proxy-Secret": "x"})
    assert me.status_code == 200
    assert me.json()["result"]["structuredContent"]["auth_method"] == AuthMethod.TRUSTED_HEADER
    assert forged.status_code == 401 and forged.json()["error"]["data"]["code"] == "UNAUTHENTICATED"
    assert [e.tool for e in sink.events] == ["whoami", "/mcp"]


def test_mcp_http_identity_comes_from_headers() -> None:
    from warded.surfaces.mcp_server import _credentials

    ctx = SimpleNamespace(headers={"Authorization": "Bearer tok-1", "X-Other": "x"})
    got = _credentials(ctx, local_subject=None)  # type: ignore[arg-type]
    assert got.bearer_token == "tok-1" and got.local_subject is None
    assert got.headers == {"x-other": "x"} and got.surface is Surface.MCP
    stdio = _credentials(SimpleNamespace(headers=None), local_subject="ana")  # type: ignore[arg-type]
    assert stdio.local_subject == "ana" and stdio.bearer_token is None


# ---------------------------------------------------------------- REST


def test_rest_routes_pass_arguments_and_bearer(demo_app: DemoApp) -> None:
    app, sink = demo_app
    client = TestClient(create_app(app))
    response = client.get("/v1/whoami", params={"role": "analyst"}, headers=bearer("ada"))
    assert response.status_code == 200
    assert (response.json()["subject"], response.json()["active_role"]) == ("ada", "analyst")
    event = sink.events[-1]
    assert event.surface is Surface.REST and event.principal is not None
    assert event.principal.auth_method is AuthMethod.STATIC_TOKEN

    rows = client.post(
        "/v1/query/sql",
        json={"sql": "SELECT email FROM customers ORDER BY id", "source": "shop", "page_size": 2},
        headers=bearer("ana"),
    )
    assert rows.status_code == 200 and rows.json()["rows"] == [["***"], ["***"]]
    assert rows.json()["page"]["next_cursor"]

    found = client.get(
        "/v1/search",
        params=[("query", "revenue"), ("kinds", "metric"), ("kinds", "field")],
        headers=bearer("mo"),
    )
    assert found.status_code == 200
    assert {h["kind"] for h in found.json()["hits"]} <= {"metric", "field"}
    described = client.get(
        "/v1/relations/shop.default.main.orders",
        params={"detail": "detailed"},
        headers=bearer("ana"),
    )
    assert described.json()["address"] == "shop.default.main.orders"


def test_rest_maps_errors_to_status_codes(
    demo_app: DemoApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sink = demo_app
    client = TestClient(create_app(app))
    denied = client.post(
        "/v1/query/sql",
        json={"sql": "SELECT unit_cost FROM products", "source": "shop"},
        headers=bearer("ana"),
    )
    assert denied.status_code == 403 and denied.json()["code"] == "COLUMN_DENIED"
    assert denied.json()["query_id"] == sink.events[-1].query_id
    privilege = client.get("/v1/audit/grants", headers=bearer("ana"))
    assert privilege.status_code == 403 and privilege.json()["code"] == "PRIVILEGE_DENIED"
    bad = client.post("/v1/query/sql", json=["not", "an", "object"], headers=bearer("ana"))
    assert bad.status_code == 400 and bad.json()["code"] == "INVALID_REQUEST"
    nobody = client.post("/v1/query/sql", json={"sql": "SELECT 1"})
    assert nobody.status_code == 401 and nobody.headers["WWW-Authenticate"] == "Bearer"
    wrong = client.get("/v1/whoami", headers={"Authorization": "Bearer not-a-demo-token"})
    assert wrong.status_code == 401

    def busy(*args: object) -> None:  # fault injection: a full concurrency budget
        raise WardedError(ErrorCode.BUSY, retry_after_s=2.5)

    monkeypatch.setattr(app, "call", busy)
    full = client.get("/v1/whoami", headers=bearer("ana"))
    assert full.status_code == 429 and full.headers["Retry-After"] == "3"

    def crash(*args: object) -> None:
        raise RuntimeError("password=hunter2")

    monkeypatch.setattr(app, "call", crash)
    boom = client.get("/v1/whoami", headers=bearer("ana"))
    assert boom.status_code == 500 and boom.json()["code"] == "INTERNAL_ERROR"
    assert "hunter2" not in boom.text


def test_rest_health_proxy_identity_and_openapi(make_demo_app: MakeDemoApp) -> None:
    proxy = TrustedHeaderConfig(
        enabled=True, subject_header="X-Forwarded-User", shared_secret_env="WARDED_PROXY_SECRET"
    )
    app, sink = make_demo_app(
        environ={"WARDED_PROXY_SECRET": "s3cret"}, identity={"trusted_header": proxy}
    )
    client = TestClient(create_app(app))
    assert client.get("/readyz").json() == {"status": "ok"}  # no source names or version
    me = client.get(
        "/v1/whoami", headers={"X-Warded-Proxy-Secret": "s3cret", "X-Forwarded-User": "mo"}
    )
    assert me.status_code == 200 and me.json()["subject"] == "mo"
    assert me.json()["auth_method"] == AuthMethod.TRUSTED_HEADER
    forged = client.get(
        "/v1/whoami", headers={"X-Warded-Proxy-Secret": "guess", "X-Forwarded-User": "ada"}
    )
    assert forged.status_code == 401 and sink.events[-1].principal is None
    spec = client.get("/openapi.json").json()
    operations = {op["operationId"] for path in spec["paths"].values() for op in path.values()}
    assert operations == set(TOOL_MODELS)
    body = spec["paths"]["/v1/query/sql"]["post"]["requestBody"]["content"]["application/json"]
    assert "sql" in body["schema"]["properties"]


def test_rest_prefix_is_configurable(demo_app: DemoApp) -> None:
    client = TestClient(create_app(demo_app[0], prefix="api/"))
    assert client.get("/api/whoami", headers=bearer("ana")).status_code == 200
    assert client.get("/v1/whoami", headers=bearer("ana")).status_code == 404


# ---------------------------------------------------------------- CLI


@pytest.fixture
def run_cli(monkeypatch: pytest.MonkeyPatch, demo_data: Path) -> Any:
    monkeypatch.delenv("WARDED_TOKEN", raising=False)
    monkeypatch.delenv("WARDED_AS", raising=False)

    def run(*args: str, config: str = DEMO_CONFIG) -> Any:
        return CliRunner().invoke(cli.app, ["-c", config, *args])

    return run


def test_cli_calls_the_service_with_local_identity_and_role(run_cli: Any) -> None:
    result = run_cli("--as", "ada", "--role", "analyst", "-o", "json", "whoami")
    assert result.exit_code == 0, result.output
    me = json.loads(result.stdout)
    assert (me["subject"], me["active_role"], me["auth_method"]) == ("ada", "analyst", "local")


def test_cli_uses_a_bearer_token_from_the_environment(
    run_cli: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WARDED_TOKEN", DEMO_TOKENS["mo"])
    result = run_cli("-o", "json", "whoami")
    assert result.exit_code == 0, result.output
    me = json.loads(result.stdout)
    assert (me["subject"], me["auth_method"]) == ("mo", "static_token")


def test_cli_semantic_builds_the_request(run_cli: Any) -> None:
    result = run_cli(
        "--as", "mo", "-o", "json", "semantic", "-m", "revenue", "-d", "orders.order_date",
        "--grain", "month", "-f", "orders.status in completed, shipped",
        "--order", "revenue:desc", "--limit", "5",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    out = json.loads(result.stdout)
    assert [c["name"] for c in out["columns"]] == ["orders.order_date__month", "revenue"]
    revenue = [row[1] for row in out["rows"]]
    assert len(revenue) == 5 and revenue == sorted(revenue, reverse=True)
    assert out["annotations"]["filtered"]  # marketing sees EMEA revenue only


def test_cli_sql_table_csv_and_explain(run_cli: Any) -> None:
    table = run_cli(
        "--as", "ana", "sql", "SELECT email FROM customers ORDER BY id", "--source", "shop",
        "--page-size", "2",
    )  # fmt: skip
    assert table.exit_code == 0, table.output
    assert "masked: email" in table.stdout and "--cursor " in table.stdout
    csv = run_cli(
        "--as", "ana", "-o", "csv", "sql", "SELECT email FROM customers ORDER BY id LIMIT 2",
        "--source", "shop",
    )  # fmt: skip
    assert csv.exit_code == 0 and csv.stdout.splitlines() == ["email", "***", "***"]
    explained = run_cli("--as", "ana", "-o", "json", "explain", "semantic", "-m", "revenue")
    assert explained.exit_code == 0, explained.output
    assert json.loads(explained.stdout)["mode"] == "semantic"
    grants = run_cli(
        "--as", "ada", "-o", "json", "grants", "shop.default.main.orders", "--principal", "ana"
    )
    assert grants.exit_code == 0, grants.output
    assert json.loads(grants.stdout)["subject"] == "ana"


@pytest.mark.parametrize(
    ("code", "exit_code"),
    [
        (ErrorCode.COLUMN_DENIED, 1),
        (ErrorCode.PRIVILEGE_DENIED, 1),
        (ErrorCode.CONFIG_INVALID, 3),
        (ErrorCode.TIMEOUT, 4),
        (ErrorCode.SOURCE_UNAVAILABLE, 4),
        (ErrorCode.INTERNAL_ERROR, 70),
    ],
)
def test_cli_exit_codes(code: ErrorCode, exit_code: int) -> None:
    assert cli.exit_code_for(WardedError(code)) == exit_code


def test_cli_reports_caller_errors_with_hint_and_query_id(run_cli: Any) -> None:
    result = run_cli("--as", "ana", "sql", "SELECT unit_cost FROM products", "--source", "shop")
    assert result.exit_code == 1
    assert "error COLUMN_DENIED (COLUMN_DENIED)" in result.output
    assert "hint: " in result.output and "query_id: " in result.output


def test_cli_config_errors_exit_3(run_cli: Any, tmp_path: Path) -> None:
    broken = tmp_path / "warded.yaml"
    broken.write_text("version: 1\nname: broken\nsources: missing.yaml\n", encoding="utf-8")
    assert run_cli("--as", "ana", "whoami", config=str(broken)).exit_code == 3


def test_cli_check_and_serve_guards(run_cli: Any) -> None:
    offline = run_cli("check", "--offline")
    assert offline.exit_code == 0 and "config ok: demo" in offline.output
    online = run_cli("check")
    assert online.exit_code == 0 and "source shop: ok" in online.output
    assert run_cli("serve", "mcp").exit_code == 2  # stdio needs --as


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("orders.order_date between 2025-01-01, 2025-12-31",
         {"field": "orders.order_date", "op": "between", "value": ["2025-01-01", "2025-12-31"]}),
        ("orders.status not_in a, b", {"field": "orders.status", "op": "not_in", "value": ["a", "b"]}),
        ("orders.total >= 10.5", {"field": "orders.total", "op": ">=", "value": 10.5}),
        ("customers.name like \"A%\"", {"field": "customers.name", "op": "like", "value": "A%"}),
    ],
)  # fmt: skip
def test_parse_filter(text: str, expected: dict[str, Any]) -> None:
    assert cli.parse_filter(text) == expected


def test_parse_filter_rejects_garbage() -> None:
    import typer

    with pytest.raises(typer.BadParameter):
        cli.parse_filter("no operator here")
    with pytest.raises(typer.BadParameter):
        cli.parse_filter("orders.id =")
