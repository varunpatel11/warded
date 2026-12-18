"""WP-6: MCP, REST and CLI adapters over a scripted ``Warded`` stand-in."""

from __future__ import annotations

import inspect
import json
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import anyio
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.shared.exceptions import MCPError
from mcp_types import CallToolResult
from pydantic import BaseModel
from typer.testing import CliRunner

from tests_paths import DEMO_DIR
from warded.context import Credentials
from warded.contracts import TOOL_MODELS, WhoAmIResponse
from warded.errors import ErrorCode, WardedError
from warded.results import Annotations, PageInfo, QueryResult, ResultColumn
from warded.surfaces import cli
from warded.surfaces.mcp_server import TOOL_ANNOTATIONS, build_mcp_server
from warded.surfaces.rest import create_app
from warded.types import AuthMethod, DataType, Surface

ME = WhoAmIResponse(
    subject="ana", roles=["analyst"], active_role="analyst", auth_method=AuthMethod.LOCAL
)
ROWS = QueryResult(
    query_id="q1",
    columns=[ResultColumn(name="email", type=DataType.STRING, masked=True)],
    rows=[["***"], ["***"]],
    page=PageInfo(offset=0, page_size=2, returned=2, has_more=True, next_cursor="c2"),
    annotations=Annotations(masked_columns=["email"], truncated=False),
)


class ScriptedWarded:
    """Records calls; returns ``outcome`` or raises it."""

    def __init__(self, outcome: BaseModel | Exception = ME) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, Credentials, dict[str, Any]]] = []
        self.closed = False
        self.config = SimpleNamespace(
            project=SimpleNamespace(
                server=SimpleNamespace(
                    rest_prefix="/v1", host="127.0.0.1", port=1, mcp_path="/mcp"
                ),
                audit=SimpleNamespace(sink="jsonl"),
            )
        )

    def call(self, tool: str, credentials: Credentials, arguments: dict[str, Any]) -> BaseModel:
        self.calls.append((tool, credentials, dict(arguments)))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome

    def health(self) -> dict[str, Any]:
        return {"status": "ok", "sources": {"shop": "ok"}}

    def lint(self) -> list[Any]:
        return []

    def close(self) -> None:
        self.closed = True


def with_query_id(error: WardedError, query_id: str = "qid") -> WardedError:
    error.__dict__["query_id"] = query_id
    return error


# ---------------------------------------------------------------- MCP


def call_mcp(app: ScriptedWarded, tool: str, arguments: dict[str, Any]) -> CallToolResult:
    server = build_mcp_server(app, local_subject="ana")  # type: ignore[arg-type]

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


def test_mcp_tools_publish_contract_schemas_and_hints() -> None:
    server = build_mcp_server(ScriptedWarded(), local_subject="ana")  # type: ignore[arg-type]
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


def test_mcp_call_returns_structured_content_with_local_identity() -> None:
    app = ScriptedWarded(ROWS)
    result = call_mcp(app, "query_sql", {"sql": "SELECT email FROM customers", "source": "shop"})
    assert not result.is_error
    assert result.structured_content == ROWS.model_dump(mode="json")
    assert json.loads(result.content[0].text) == ROWS.model_dump(mode="json")  # type: ignore[union-attr]
    ((tool, credentials, arguments),) = app.calls
    assert tool == "query_sql" and arguments == {
        "sql": "SELECT email FROM customers",
        "source": "shop",
    }
    assert credentials.surface is Surface.MCP and credentials.local_subject == "ana"
    assert credentials.bearer_token is None


def test_mcp_caller_errors_are_tool_results() -> None:
    error = with_query_id(
        WardedError(ErrorCode.COLUMN_DENIED, "no", details={"column": "unit_cost"})
    )
    result = call_mcp(ScriptedWarded(error), "query_sql", {"sql": "SELECT unit_cost FROM products"})
    assert result.is_error
    assert result.structured_content is not None
    assert result.structured_content["code"] == "COLUMN_DENIED"
    assert result.structured_content["query_id"] == "qid"
    assert result.content[0].text.startswith("COLUMN_DENIED: no")  # type: ignore[union-attr]


def test_mcp_internal_errors_use_the_protocol_error_channel() -> None:
    for outcome in (with_query_id(WardedError(ErrorCode.INTERNAL_ERROR)), RuntimeError("secret")):
        with pytest.raises(MCPError) as exc:
            call_mcp(ScriptedWarded(outcome), "whoami", {})
        assert exc.value.code == -32603 and "secret" not in exc.value.message
        if isinstance(outcome, WardedError):
            assert exc.value.data == {"query_id": "qid"}


def test_mcp_streamable_http_reads_the_bearer_token_per_request() -> None:
    app = ScriptedWarded()
    server = build_mcp_server(app)  # type: ignore[arg-type]
    http = server.streamable_http_app(
        streamable_http_path="/mcp", json_response=True, stateless_http=True
    )
    headers = {
        "Authorization": "Bearer tok-1",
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
    assert response.status_code == 200
    assert response.json()["result"]["structuredContent"]["subject"] == "ana"
    ((_, credentials, _),) = app.calls
    assert credentials.bearer_token == "tok-1" and credentials.local_subject is None
    assert "authorization" not in credentials.headers


def test_mcp_http_identity_comes_from_headers() -> None:
    from warded.surfaces.mcp_server import _credentials

    ctx = SimpleNamespace(headers={"Authorization": "Bearer tok-1", "X-Other": "x"})
    got = _credentials(ctx, local_subject=None)  # type: ignore[arg-type]
    assert got.bearer_token == "tok-1" and got.local_subject is None
    assert got.headers == {"x-other": "x"} and got.surface is Surface.MCP
    stdio = _credentials(SimpleNamespace(headers=None), local_subject="ana")  # type: ignore[arg-type]
    assert stdio.local_subject == "ana" and stdio.bearer_token is None


# ---------------------------------------------------------------- REST


@pytest.fixture
def rest() -> Iterator[tuple[ScriptedWarded, TestClient]]:
    app = ScriptedWarded()
    with TestClient(create_app(app)) as client:  # type: ignore[arg-type]
        yield app, client


AUTH = {"Authorization": "Bearer tok-ana"}


def test_rest_routes_pass_arguments_and_bearer(rest: tuple[ScriptedWarded, TestClient]) -> None:
    app, client = rest
    response = client.get("/v1/whoami", params={"role": "analyst"}, headers=AUTH)
    assert response.status_code == 200 and response.json()["subject"] == "ana"
    tool, credentials, arguments = app.calls[-1]
    assert (tool, arguments) == ("whoami", {"role": "analyst"})
    assert credentials.bearer_token == "tok-ana" and credentials.surface is Surface.REST
    assert "authorization" not in credentials.headers

    app.outcome = ROWS
    response = client.post("/v1/query/sql", json={"sql": "SELECT 1", "page_size": 2}, headers=AUTH)
    assert response.status_code == 200 and response.json()["rows"] == [["***"], ["***"]]
    assert app.calls[-1][0] == "query_sql" and app.calls[-1][2] == {
        "sql": "SELECT 1",
        "page_size": 2,
    }

    client.get(
        "/v1/search",
        params=[("query", "rev"), ("kinds", "metric"), ("kinds", "field")],
        headers=AUTH,
    )
    assert app.calls[-1][2] == {"query": "rev", "kinds": ["metric", "field"]}
    client.get(
        "/v1/relations/shop.default.main.orders", params={"detail": "detailed"}, headers=AUTH
    )
    assert app.calls[-1][:3:2] == (
        "describe_relation",
        {"detail": "detailed", "name": "shop.default.main.orders"},
    )


def test_rest_maps_errors_to_status_codes(rest: tuple[ScriptedWarded, TestClient]) -> None:
    app, client = rest
    app.outcome = with_query_id(WardedError(ErrorCode.COLUMN_DENIED))
    denied = client.post(
        "/v1/query/sql", json={"sql": "SELECT unit_cost FROM products"}, headers=AUTH
    )
    assert denied.status_code == 403 and denied.json()["code"] == "COLUMN_DENIED"
    assert denied.json()["query_id"] == "qid"
    app.outcome = WardedError(ErrorCode.BUSY, retry_after_s=2.5)
    busy = client.get("/v1/whoami", headers=AUTH)
    assert busy.status_code == 429 and busy.headers["Retry-After"] == "3"
    app.outcome = RuntimeError("password=hunter2")
    boom = client.get("/v1/whoami", headers=AUTH)
    assert boom.status_code == 500 and boom.json()["code"] == "INTERNAL_ERROR"
    assert "hunter2" not in boom.text
    bad = client.post("/v1/query/sql", json=["not", "an", "object"], headers=AUTH)
    assert bad.status_code == 400 and bad.json()["code"] == "INVALID_REQUEST"
    nobody = client.post("/v1/query/sql", json={"sql": "SELECT 1"})
    assert nobody.status_code == 401 and nobody.headers["WWW-Authenticate"] == "Bearer"


def test_rest_health_proxy_identity_and_openapi(rest: tuple[ScriptedWarded, TestClient]) -> None:
    app, client = rest
    assert client.get("/readyz").json()["sources"] == {"shop": "ok"}
    client.get("/v1/whoami", headers={"X-Warded-Proxy-Secret": "s", "X-Forwarded-User": "ana"})
    credentials = app.calls[-1][1]
    assert credentials.bearer_token is None and credentials.headers["x-forwarded-user"] == "ana"
    spec = client.get("/openapi.json").json()
    operations = {op["operationId"] for path in spec["paths"].values() for op in path.values()}
    assert operations == set(TOOL_MODELS)
    body = spec["paths"]["/v1/query/sql"]["post"]["requestBody"]["content"]["application/json"]
    assert "sql" in body["schema"]["properties"]


def test_rest_prefix_is_configurable() -> None:
    client = TestClient(create_app(ScriptedWarded(), prefix="api/"))  # type: ignore[arg-type]
    assert client.get("/api/whoami", headers=AUTH).status_code == 200


# ---------------------------------------------------------------- CLI


@pytest.fixture
def scripted_cli(monkeypatch: pytest.MonkeyPatch) -> ScriptedWarded:
    app = ScriptedWarded()
    monkeypatch.setattr(cli.Warded, "from_project", classmethod(lambda cls, path: app))
    monkeypatch.delenv("WARDED_TOKEN", raising=False)
    monkeypatch.delenv("WARDED_AS", raising=False)
    return app


def run_cli(*args: str) -> Any:
    return CliRunner().invoke(cli.app, ["-c", "demo/warded.yaml", *args])


def test_cli_calls_the_service_with_local_identity_and_role(scripted_cli: ScriptedWarded) -> None:
    result = run_cli("--as", "ana", "--role", "analyst", "-o", "json", "whoami")
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["subject"] == "ana"
    ((tool, credentials, arguments),) = scripted_cli.calls
    assert (tool, arguments) == ("whoami", {"role": "analyst"})
    assert credentials.surface is Surface.CLI and credentials.local_subject == "ana"
    assert scripted_cli.closed


def test_cli_uses_a_bearer_token_from_the_environment(
    scripted_cli: ScriptedWarded, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WARDED_TOKEN", "tok-env")
    assert run_cli("whoami").exit_code == 0
    assert scripted_cli.calls[-1][1].bearer_token == "tok-env"


def test_cli_semantic_builds_the_request(scripted_cli: ScriptedWarded) -> None:
    scripted_cli.outcome = ROWS
    result = run_cli(
        "--as", "mo", "semantic", "-m", "revenue", "-d", "orders.order_date", "--grain", "month",
        "-f", "customers.region = EMEA", "-f", "orders.id in 1, 2", "-f", "orders.note is_null",
        "--order", "revenue:desc", "--limit", "5",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    arguments = scripted_cli.calls[-1][2]
    assert arguments == {
        "metrics": ["revenue"],
        "dimensions": ["orders.order_date"],
        "filters": [
            {"field": "customers.region", "op": "=", "value": "EMEA"},
            {"field": "orders.id", "op": "in", "value": [1, 2]},
            {"field": "orders.note", "op": "is_null"},
        ],
        "time_grain": "month",
        "order_by": [{"field": "revenue", "direction": "desc"}],
        "limit": 5,
    }
    assert "masked: email" in result.stdout and "--cursor c2" in result.stdout


def test_cli_sql_csv_and_explain(scripted_cli: ScriptedWarded) -> None:
    scripted_cli.outcome = ROWS
    result = run_cli(
        "--as", "ana", "-o", "csv", "sql", "SELECT email FROM customers", "--source", "shop"
    )
    assert result.exit_code == 0 and result.stdout.splitlines() == ["email", "***", "***"]
    assert scripted_cli.calls[-1][2] == {"sql": "SELECT email FROM customers", "source": "shop"}
    run_cli("--as", "ana", "explain", "semantic", "-m", "revenue")
    assert scripted_cli.calls[-1][:3:2] == (
        "explain_query",
        {"semantic": {"metrics": ["revenue"], "dimensions": []}},
    )
    run_cli("--as", "ada", "grants", "orders", "--principal", "ana")
    assert scripted_cli.calls[-1][2] == {"object": "orders", "principal": "ana"}


@pytest.mark.parametrize(
    ("code", "exit_code"),
    [
        (ErrorCode.COLUMN_DENIED, 1),
        (ErrorCode.CONFIG_INVALID, 3),
        (ErrorCode.TIMEOUT, 4),
        (ErrorCode.SOURCE_UNAVAILABLE, 4),
        (ErrorCode.INTERNAL_ERROR, 70),
    ],
)
def test_cli_exit_codes(scripted_cli: ScriptedWarded, code: ErrorCode, exit_code: int) -> None:
    scripted_cli.outcome = with_query_id(WardedError(code, hint="try this"))
    result = run_cli("--as", "ana", "whoami")
    assert result.exit_code == exit_code
    assert f"error {code}" in result.output and "hint: try this" in result.output


def test_cli_config_errors_exit_3(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(cls: object, path: object) -> object:
        raise WardedError(ErrorCode.CONFIG_INVALID, "policies.yaml: bad")

    monkeypatch.setattr(cli.Warded, "from_project", classmethod(broken))
    assert run_cli("--as", "ana", "whoami").exit_code == 3


def test_cli_check_and_serve_guards(scripted_cli: ScriptedWarded) -> None:
    offline = CliRunner().invoke(
        cli.app, ["-c", str(DEMO_DIR / "warded.yaml"), "check", "--offline"]
    )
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
