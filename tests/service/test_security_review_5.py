"""Regressions for the fifth security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 8.

N1.  A request without valid credentials is never JSON-parsed or SQL-tokenized, on
     REST and MCP over HTTP: its body is only hashed for the audit record. A known
     caller's body is counted before it is parsed, and one with more than
     limits.max_request_values values is refused. MCP over HTTP has warded's gate in
     front of the SDK: 401 before the SDK reads anything, 413 with Connection: close.
F-a. A runtime directory left by a sandbox killed together with its zygote is removed
     by the next sandbox to start; one whose owner is alive never is.
F-b. A request line with headers over 16 KiB is refused, also when it arrives whole.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import fcntl
import hashlib
import json
import os
import random
import signal
import socket
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import anyio
import httpx2
import pydantic_core
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import transport_security
from sqlglot.dialects.dialect import Dialect

from support.project import DEMO_TOKENS, with_project
from support.web import (
    asgi_call,
    asgi_scope,
    http_get,
    http_post,
    memory,
    project_copy,
    serve_subprocess,
)
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.config.models import LimitsConfig
from warded.context import Credentials
from warded.contracts import TOOL_MODELS, QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.sandbox import OWNER_LOCK, _Zygote, sweep_runtimes
from warded.service import Warded
from warded.surfaces import rest
from warded.surfaces.mcp_server import build_http_app
from warded.surfaces.serving import json_values
from warded.types import Surface

Make = Callable[..., tuple[Warded, MemorySink]]

MARKER = "n1-marker-6c9b0f"
"""Written into every body these tests send without valid credentials: a parser or
tokenizer that sees it has read what it must not."""

JSON = {"Content-Type": "application/json"}
MCP = {
    "Accept": "application/json, text/event-stream",
    "MCP-Protocol-Version": "2025-11-25",
    "Content-Type": "application/json",
}
LIMIT = LimitsConfig().max_request_values


def bearer(subject: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {DEMO_TOKENS[subject]}"}


def _body_hash(raw: bytes) -> str:
    return "sha256-body:" + hashlib.sha256(raw).hexdigest()


def _amplifying(document: dict[str, Any], size: int) -> bytes:
    """``document`` as compact JSON with its ``"__pad__"`` value replaced by a list of
    empty lists, so that the body is about ``size`` bytes: the shape the review used,
    which parses to about 25 times its size."""
    base = json.dumps(document, separators=(",", ":"))
    count = (size - len(base)) // 3
    return base.replace('"__pad__"', "[" + ",".join(["[]"] * count) + "]").encode()


def _sql(extra: str = "") -> str:
    return f"SELECT email FROM customers WHERE name = '{MARKER}'{extra}"


def _mcp_call(arguments: dict[str, Any], tool: str = "query_sql") -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


@pytest.fixture
def parsed(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Everything in this process that parses JSON, tokenizes SQL or lets the MCP SDK
    buffer a request, recorded whenever it is given ``MARKER`` (the SDK: any request)."""
    seen: list[str] = []

    def spy(name: str, real: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(data: Any, *args: Any, **kwargs: Any) -> Any:
            text = data if isinstance(data, str) else ""
            if isinstance(data, bytes | bytearray | memoryview):
                text = bytes(data).decode("utf-8", "replace")
            if MARKER in text:
                seen.append(name)
            return real(data, *args, **kwargs)

        return wrapper

    monkeypatch.setattr(json, "loads", spy("json.loads", json.loads))
    monkeypatch.setattr(pydantic_core, "from_json", spy("from_json", pydantic_core.from_json))
    tokenize = Dialect.tokenize

    def tokenizer(self: Dialect, sql: str, *args: Any, **kwargs: Any) -> Any:
        if MARKER in sql:
            seen.append("tokenize")
        return tokenize(self, sql, *args, **kwargs)

    monkeypatch.setattr(Dialect, "tokenize", tokenizer)
    buffer = transport_security.RequestBodyLimitMiddleware.__call__

    async def buffered(self: Any, scope: Any, receive: Any, send: Any) -> None:
        seen.append("sdk")
        await buffer(self, scope, receive, send)

    monkeypatch.setattr(transport_security.RequestBodyLimitMiddleware, "__call__", buffered)
    return seen


# =========================================================================== N1: counting


@pytest.mark.parametrize(
    ("text", "values"),
    [
        ('{"sql": "SELECT a, b, c FROM t WHERE x IN (1, 2, 3) -- {[:", "source": "shop"}', 4),
        ("[]", 1),
        ("{}", 1),
        ("1", 0),
        ('"a, b: [c]"', 0),
        ("[1, 2, 3]", 3),
        ('{"a": {"b": [1, {"c": 2}]}}', 8),
        (r'{"q": "a \"quoted, [part]\" b", "r": 1}', 4),
        (r'{"q": "a backslash at the end \\", "r": [1, 2]}', 6),
        (r'{"q": "\\\"still inside, [x]\\\\", "r": {}}', 5),
        ('{"q": "a string that never ends, [1, 2, 3]', 2),
        ('"a" "b", [1, 2]', 0),  # a parser stops at the second string, and so does the count
        ('{"é": "😀, [", "ü": ["\\u0022,", 1]}', 6),
    ],
)
def test_n1_json_values_counts_structure_outside_strings(text: str, values: int) -> None:
    assert json_values(text.encode()) == values


def _walked(text: str) -> int:
    """The same count, the slow way: a character walk that tracks strings and escapes."""
    count, inside, escaped = 0, False, False
    for char in text:
        if inside:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                inside = False
        elif char == '"':
            inside = True
        elif char in "[{,:":
            count += 1
    return count


def _random_value(rng: random.Random, depth: int = 0) -> Any:
    roll = rng.random()
    if depth > 4 or roll < 0.4:
        alphabet = 'ab ,:[]{}"\\/\n\t\x01é😀'
        return rng.choice(
            [
                "".join(rng.choice(alphabet) for _ in range(rng.randrange(8))),
                rng.randrange(-1000, 1000),
                rng.random(),
                True,
                None,
            ]
        )
    if roll < 0.7:
        return [_random_value(rng, depth + 1) for _ in range(rng.randrange(5))]
    return {
        "".join(rng.choice('k,:"\\[') for _ in range(rng.randrange(1, 4))): _random_value(
            rng, depth + 1
        )
        for _ in range(rng.randrange(5))
    }


def test_n1_json_values_matches_a_character_walk_on_random_documents() -> None:
    rng = random.Random(5)
    for _ in range(500):
        text = json.dumps(_random_value(rng), ensure_ascii=rng.random() < 0.5)
        assert json_values(text.encode()) == _walked(text), text


@pytest.mark.parametrize(
    "raw",
    [
        b'"' * (1 << 20),
        b'"\\"' * (1 << 18),
        b"\\" * (1 << 20),
        b"[" * (1 << 20),
        b"[" + b'"a",' * (1 << 18) + b"0]",
        b'{"q":"' + b'\\\\\\",' * (1 << 18) + b'"}',
    ],
    ids=["quotes", "escaped-quotes", "backslashes", "brackets", "short-strings", "escapes"],
)
def test_n1_json_values_stays_linear_on_hostile_bytes(raw: bytes) -> None:
    started = time.perf_counter()
    counted = json_values(raw, LIMIT)
    assert time.perf_counter() - started < 0.5
    # It stops where a parser would, or one step past the limit (a run of brackets is
    # counted in one step).
    assert counted <= LIMIT + 1 or set(raw) == {ord("[")}


def _items(make: Callable[[int], bytes], limit: int) -> bytes:
    """A list of as many ``make(i)`` as fit within ``limit`` values."""
    per_item = json_values(make(0)) + 1  # its own values and the comma after it
    return b"[" + b",".join(make(i) for i in range((limit - 1) // per_item)) + b"]"


@pytest.mark.parametrize(
    "make",
    [
        lambda i: b"[]",
        lambda i: b"{}",
        lambda i: b"[0]",
        lambda i: b'{"a":0}',
        lambda i: b'{"k%d":"v%d"}' % (i, i),
        lambda i: b'{"k%d":[]}' % i,
        lambda i: b'"ab"',
        lambda i: b"0.5",
        lambda i: b'["ab"]',
    ],
    ids=[
        "lists",
        "objects",
        "lists-of-one",
        "members",
        "distinct",
        "keyed-lists",
        "strings",
        "floats",
        "string-lists",
    ],
)
def test_n1_a_body_within_the_value_limit_parses_to_a_bounded_size(
    make: Callable[[int], bytes],
) -> None:
    raw = _items(make, LIMIT)
    values = json_values(raw)
    assert values <= LIMIT
    tracemalloc.start()
    try:
        value = json.loads(raw)
        built, _ = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    del value
    # The bound the documentation gives: about 128 bytes per value, plus the text.
    assert built <= 128 * values + 4 * len(raw) + 4096, (built, values, len(raw))


# =========================================================================== N1: REST

TOOL_NAMES = {
    "/v1/query/sql": "query_sql",
    "/v1/query/semantic": "query_semantic",
    "/v1/explain/query": "explain_query",
    "/v1/explain/grants": "explain_grants",
}


@pytest.mark.parametrize(
    "path", ["/v1/query/sql", "/v1/query/semantic", "/v1/explain/query", "/v1/explain/grants"]
)
@pytest.mark.parametrize(
    "auth",
    [{}, {"Authorization": "Bearer nope"}, {"X-Warded-Proxy-Secret": "guess"}],
    ids=["none", "wrong-token", "proxy-secret-without-proxy"],
)
def test_n1_rest_never_parses_or_tokenizes_a_body_without_valid_credentials(
    make_app: Make, parsed: list[str], path: str, auth: dict[str, str]
) -> None:
    app, sink = make_app()
    client = TestClient(rest.create_app(app))
    raw = _amplifying({"sql": _sql(), "source": "shop", "x": "__pad__"}, 256 * 1024)
    response = client.post(path, content=raw, headers={**JSON, **auth})
    assert response.status_code == 401 and response.json()["code"] == "UNAUTHENTICATED"
    assert response.headers["www-authenticate"] == "Bearer"
    assert parsed == []  # neither parsed nor tokenized, by warded or anything else
    (event,) = sink.events
    assert event.principal is None and event.error_code is ErrorCode.UNAUTHENTICATED
    assert event.tool == TOOL_NAMES[path] and event.surface is Surface.REST
    assert event.sql_fingerprint == _body_hash(raw)  # hashed, never tokenized
    assert (event.sql, event.objects, event.mode) == (None, [], None)
    assert response.json()["query_id"] == event.query_id


def test_n1_rest_get_routes_read_nothing_of_a_refused_request(
    make_app: Make, parsed: list[str]
) -> None:
    app, sink = make_app()
    client = TestClient(rest.create_app(app))
    response = client.get("/v1/whoami", params={"sql": _sql()})
    assert response.status_code == 401
    assert parsed == []
    (event,) = sink.events
    assert (event.tool, event.sql_fingerprint, event.sql) == ("whoami", None, None)


def test_n1_rest_counts_a_known_callers_body_before_parsing_it(
    make_app: Make, demo_config: LoadedConfig, parsed: list[str]
) -> None:
    app, sink = make_app(config=with_project(demo_config, limits={"max_request_values": 100}))
    client = TestClient(rest.create_app(app))
    many = json.dumps({"sql": _sql(), "source": "shop", "x": [0] * 100}).encode()
    response = client.post("/v1/query/sql", content=many, headers={**JSON, **bearer("ana")})
    assert response.status_code == 400
    detail = response.json()
    assert detail["code"] == "INVALID_REQUEST"
    assert detail["details"] == {"limit": "max_request_values", "max_request_values": 100}
    assert parsed == []  # refused before it was parsed
    (event,) = sink.events
    assert event.principal is not None and event.principal.subject == "ana"
    assert event.sql_fingerprint == _body_hash(many) and event.sql is None
    # Within the limit, the same request shape runs (an IN list of 90 values).
    fits = {"sql": "SELECT count(*) FROM customers WHERE id IN (" + ",".join(["1"] * 90) + ")"}
    fits_body = json.dumps({**fits, "source": "shop"}).encode()
    assert json_values(fits_body) < 100
    ok = client.post("/v1/query/sql", content=fits_body, headers={**JSON, **bearer("ana")})
    assert ok.status_code == 200 and ok.json()["rows"] == [[1]]
    semantic = {
        "metrics": ["revenue"],
        "filters": [{"field": "orders.status", "op": "in", "value": ["completed"] * 80}],
    }
    answer = client.post("/v1/query/semantic", json=semantic, headers=bearer("ana"))
    assert answer.status_code == 200, answer.text


def test_n1_rest_refuses_the_reviews_body_unparsed_with_the_default_limits(
    make_app: Make, parsed: list[str]
) -> None:
    app, sink = make_app()
    client = TestClient(rest.create_app(app))
    raw = _amplifying({"sql": _sql(), "x": "__pad__"}, (1 << 20) - 64)  # under 1 MiB
    nobody = client.post("/v1/query/sql", content=raw, headers=JSON)
    known = client.post("/v1/query/sql", content=raw, headers={**JSON, **bearer("ana")})
    assert (nobody.status_code, known.status_code) == (401, 400)
    assert known.json()["details"]["limit"] == "max_request_values"
    assert parsed == []
    assert [e.sql_fingerprint for e in sink.events] == [_body_hash(raw)] * 2


def test_n1_rest_reads_json_as_utf8_only(make_app: Make) -> None:
    app, _ = make_app()
    client = TestClient(rest.create_app(app))
    query = {"sql": "SELECT 1 AS x", "source": "shop"}
    for encoding in ("utf-16", "utf-32"):  # json.loads would decode both (RFC 8259: UTF-8)
        body = json.dumps(query).encode(encoding)
        response = client.post("/v1/query/sql", content=body, headers={**JSON, **bearer("ana")})
        assert response.status_code == 400 and response.json()["code"] == "INVALID_REQUEST"
    with_bom = b"\xef\xbb\xbf" + json.dumps(query).encode()  # as json.loads accepts it
    response = client.post("/v1/query/sql", content=with_bom, headers={**JSON, **bearer("ana")})
    assert response.status_code == 200 and response.json()["rows"] == [[1]]


def test_n1_the_service_never_tokenizes_an_unknown_callers_sql(
    make_app: Make, parsed: list[str]
) -> None:
    app, sink = make_app()
    nobody = Credentials(surface=Surface.PYTHON, bearer_token="nope")
    sql = _sql()
    with pytest.raises(WardedError) as refused:
        app.query_sql(nobody, QuerySqlRequest(sql=sql, source="shop"))
    assert refused.value.code is ErrorCode.UNAUTHENTICATED
    with pytest.raises(WardedError) as invalid:  # invalid arguments, checked first
        app.call("query_sql", nobody, {"sql": sql, "bogus": 1})
    assert invalid.value.code is ErrorCode.INVALID_REQUEST
    assert parsed == []
    raw = "sha256-raw:" + hashlib.sha256(sql.encode()).hexdigest()
    assert [(e.principal, e.sql_fingerprint, e.sql) for e in sink.events] == [(None, raw, None)] * 2
    # A known caller's refused SQL is still recorded from its tokens.
    with pytest.raises(WardedError):
        app.call(
            "query_sql", Credentials(Surface.PYTHON, local_subject="ana"), {"sql": sql, "x": 1}
        )
    assert parsed == ["tokenize"]
    assert sink.events[-1].sql_fingerprint is not None
    assert sink.events[-1].sql_fingerprint.startswith("sha256-tokens:")


# =========================================================================== N1: MCP


@pytest.mark.parametrize(
    "auth",
    [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic YTpi"}],
    ids=["none", "wrong-token", "not-bearer"],
)
def test_n1_mcp_refuses_unknown_callers_before_the_sdk_reads_anything(
    make_app: Make, parsed: list[str], auth: dict[str, str]
) -> None:
    app, sink = make_app()
    call = _mcp_call({"sql": _sql(), "source": "shop", "x": "__pad__"})
    raw = _amplifying(call, 256 * 1024)
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        response = client.post("/mcp", content=raw, headers={**MCP, **auth})
    assert response.status_code == 401 and response.headers["www-authenticate"] == "Bearer"
    answer = response.json()
    assert answer["id"] is None and answer["error"]["code"] == -32600
    assert answer["error"]["data"]["code"] == "UNAUTHENTICATED"
    assert answer["error"]["message"].startswith("UNAUTHENTICATED: ")
    assert parsed == []  # the SDK never saw it; nothing parsed or tokenized it
    (event,) = sink.events
    assert (event.tool, event.surface, event.error_code) == ("/mcp", "mcp", "UNAUTHENTICATED")
    assert event.principal is None and event.sql_fingerprint == _body_hash(raw)
    assert answer["error"]["data"]["query_id"] == event.query_id


def _endless(chunk: int = 16 * 1024, total: int = 8 << 20) -> Iterator[bytes]:
    for _ in range(total // chunk):
        yield b"x" * chunk


@pytest.mark.parametrize("who", [None, "mo"])
@pytest.mark.parametrize("declared", [True, False], ids=["declared", "chunked"])
def test_n1_mcp_refuses_a_body_over_the_limit_with_413_and_closes(
    make_app: Make, demo_config: LoadedConfig, parsed: list[str], who: str | None, declared: bool
) -> None:
    limit = 64 * 1024
    app, sink = make_app(config=with_project(demo_config, limits={"max_request_bytes": limit}))
    headers = {**MCP, **(bearer(who) if who else {})}
    if declared:
        headers["content-length"] = str(8 << 20)
    else:
        headers["transfer-encoding"] = "chunked"
    status, out, body, read = asgi_call(build_http_app(app), "/mcp", _endless(), headers)
    assert status == 413 and out["connection"] == "close"
    assert read == 0 if declared else read <= limit // (16 * 1024) + 2
    error = json.loads(body)["error"]
    assert error["data"]["details"] == {"limit": "max_request_bytes", "max_request_bytes": limit}
    assert parsed == []
    (event,) = sink.events
    assert (event.tool, event.error_code) == ("/mcp", ErrorCode.INVALID_REQUEST)
    assert (event.principal.subject if event.principal else None) == who


def test_n1_mcp_counts_a_known_callers_body_before_the_sdk_parses_it(
    make_app: Make, demo_config: LoadedConfig, parsed: list[str]
) -> None:
    app, sink = make_app(config=with_project(demo_config, limits={"max_request_values": 100}))
    raw = json.dumps(_mcp_call({"sql": _sql(), "x": [0] * 100})).encode()
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        response = client.post("/mcp", content=raw, headers={**MCP, **bearer("mo")})
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["data"]["details"] == {"limit": "max_request_values", "max_request_values": 100}
    assert parsed == []
    (event,) = sink.events
    assert event.principal is not None and event.principal.subject == "mo"
    assert event.sql_fingerprint == _body_hash(raw)


def test_n1_mcp_still_serves_known_callers_and_only_the_health_check_is_open(
    make_app: Make,
) -> None:
    app, sink = make_app()
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    query = _mcp_call({"sql": "SELECT email FROM customers ORDER BY id LIMIT 2", "source": "shop"})
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        tools = client.post("/mcp", json=listing, headers={**MCP, **bearer("ana")})
        rows = client.post("/mcp", json=query, headers={**MCP, **bearer("ana")})
        assert client.get("/healthz").status_code == 200
        assert client.get("/elsewhere").status_code == 401  # fail closed: 401 before 404
        assert client.get("/elsewhere", headers=bearer("ana")).status_code == 404
    assert tools.status_code == 200
    assert [t["name"] for t in tools.json()["result"]["tools"]] == list(TOOL_MODELS)
    assert rows.status_code == 200
    assert rows.json()["result"]["structuredContent"]["rows"] == [["***"], ["***"]]
    assert [e.tool for e in sink.events] == ["query_sql"]  # health, unknown paths: no record


@pytest.mark.parametrize(
    ("path", "audited"),
    [
        ("/mcp%0A", True),  # arrives as "/mcp\n", which the SDK's ^/mcp$ route still matches
        ("/mcp%0a", True),
        ("/m%63p", True),
        ("/mcp/", False),
        ("//mcp", False),
        ("/MCP", False),
        ("/healthz%0A", False),
    ],
)
def test_n1_no_path_variant_reaches_the_sdk_without_credentials(
    make_app: Make, parsed: list[str], path: str, audited: bool
) -> None:
    app, sink = make_app()
    raw = json.dumps(_mcp_call({"sql": _sql()})).encode()
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        posted = client.post(path, content=raw, headers=MCP)
        streamed = client.get(path, headers={**MCP, "Accept": "text/event-stream"})
    assert (posted.status_code, streamed.status_code) == (401, 401)
    assert parsed == []  # the SDK neither buffered nor parsed anything
    assert [e.tool for e in sink.events] == (["/mcp"] * 2 if audited else [])


def _leaves_mid_body(api: Any, path: str, headers: dict[str, str]) -> list[dict[str, Any]]:
    """Drive ``api`` with a client that sends part of a body, then leaves: what the
    application sent (to nobody). An exception from the application propagates."""
    messages = iter(
        [{"type": "http.request", "body": b'{"sql": "SELECT 1', "more_body": True}],
    )

    async def receive() -> dict[str, Any]:
        return next(messages, {"type": "http.disconnect"})

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    anyio.run(api, asgi_scope(path, headers), receive, send)
    return sent


@pytest.mark.parametrize("who", [None, "ana"])
def test_n1_a_client_that_leaves_mid_body_is_handled_quietly(
    make_app: Make, who: str | None
) -> None:
    app, sink = make_app()
    headers = {**MCP, **(bearer(who) if who else {})}
    for api, path, tool in (
        (rest.create_app(app), "/v1/query/sql", "query_sql"),
        (build_http_app(app), "/mcp", "/mcp"),
    ):
        before = len(sink.events)
        _leaves_mid_body(api, path, headers)  # nothing escapes to be logged as an error
        events = [(e.tool, e.error_code, e.sql_fingerprint) for e in sink.events[before:]]
        if who is None:  # refused from its headers: audited, with nothing hashed
            assert events == [(tool, ErrorCode.UNAUTHENTICATED, None)]
        else:  # nothing was decided
            assert events == []


# =========================================================================== F-b


def test_fb_a_head_over_16_kib_is_refused_on_both_surfaces(make_app: Make) -> None:
    app, sink = make_app()
    pad = {"X-Pad": "a" * 17_000}
    rest_client = TestClient(rest.create_app(app))
    response = rest_client.get("/v1/whoami", headers={**bearer("ana"), **pad})
    assert response.status_code == 431 and response.headers["connection"] == "close"
    assert response.json()["details"] == {"limit": "max_header_bytes", "max_header_bytes": 16384}
    event = sink.events[-1]
    assert event.tool == "whoami" and event.principal is not None
    fits = rest_client.get("/v1/whoami", headers={**bearer("ana"), "X-Pad": "a" * 15_000})
    assert fits.status_code == 200
    with TestClient(build_http_app(app), base_url="http://127.0.0.1:8790") as client:
        mcp = client.post("/mcp", json=_mcp_call({}), headers={**MCP, **bearer("ana"), **pad})
    assert mcp.status_code == 431 and mcp.json()["error"]["data"]["code"] == "INVALID_REQUEST"
    assert sink.events[-1].tool == "/mcp"


# =========================================================================== live servers


def _concurrently(send: Callable[[], int], times: int = 10) -> list[int]:
    with concurrent.futures.ThreadPoolExecutor(times) as pool:
        return list(pool.map(lambda _: send(), range(times)))


def _grown(before: dict[str, int], after: dict[str, int]) -> int:
    """Growth of resident memory, in MiB."""
    return (after["VmRSS"] - before["VmRSS"]) // 1024


def _head_in_one_write(port: int, pad: int) -> int:
    """A GET whose headers arrive whole in one write: ``pad`` bytes of one header."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        head = f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: {'a' * pad}\r\n\r\n"
        sock.sendall(head.encode())
        reply = sock.recv(4096)
    return int(reply.split(b" ", 2)[1])


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="needs /proc")
def test_n1_live_rest_memory_stays_flat_under_amplifying_bodies(
    tmp_path: Path, demo_data: Path
) -> None:
    project = project_copy(tmp_path)
    raw = _amplifying({"sql": "select 1", "x": "__pad__"}, (1 << 20) - 64)
    small = json.dumps(
        {"sql": "SELECT email FROM customers ORDER BY id LIMIT 2", "source": "shop"}
    ).encode()
    known = {**JSON, **bearer("ana")}
    with serve_subprocess(project, tmp_path / "server.log", "rest") as (pid, port):
        for _ in range(2):  # warm every path before measuring
            assert http_post(port, raw, JSON)[0] == 401
            assert http_post(port, raw, known)[0] == 400
            assert http_post(port, small, known)[0] == 200
        start = memory(pid)
        unknown = _concurrently(lambda: http_post(port, raw, JSON)[0])
        after_unknown = memory(pid)
        counted = _concurrently(lambda: http_post(port, raw, known)[0])
        after_known = memory(pid)
        status, answer = http_post(port, small, known)
        assert status == 200 and json.loads(answer)["rows"] == [["***"], ["***"]]
        assert _head_in_one_write(port, 17_000) in (400, 431)  # was 200
        assert _head_in_one_write(port, 15_000) == 200
    assert unknown == [401] * 10 and counted == [400] * 10
    # Before the fix 10 such bodies raised the server by about 230 MB.
    assert _grown(start, after_unknown) < 16, (start, after_unknown)
    assert _grown(start, after_known) < 48, (start, after_known)


def _messages(error: BaseException) -> Iterator[str]:
    """The messages of an exception, the ones it groups and the ones that caused it."""
    yield str(error)
    for inner in getattr(error, "exceptions", ()):
        yield from _messages(inner)
    if error.__cause__ is not None:
        yield from _messages(error.__cause__)


async def _real_client(url: str, headers: dict[str, str]) -> tuple[list[str], Any]:
    async with (
        httpx2.AsyncClient(headers=headers, timeout=60) as http,
        Client(streamable_http_client(url, http_client=http)) as client,
    ):
        tools = await client.list_tools()
        result = await client.call_tool(
            "query_sql",
            {"sql": "SELECT email FROM customers ORDER BY id LIMIT 2", "source": "shop"},
        )
        return [tool.name for tool in tools.tools], result.structured_content


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="needs /proc")
def test_n1_live_mcp_gate_with_a_real_client(tmp_path: Path, demo_data: Path) -> None:
    project = project_copy(tmp_path)
    raw = _amplifying(_mcp_call({"sql": "select 1", "x": "__pad__"}), (1 << 20) - 64)
    known = {**MCP, **bearer("ana")}
    with serve_subprocess(project, tmp_path / "server.log", "mcp", "--transport", "http") as (
        pid,
        port,
    ):
        url = f"http://127.0.0.1:{port}/mcp"
        names, content = anyio.run(_real_client, url, bearer("ana"))
        for _ in range(2):
            assert http_post(port, raw, MCP, path="/mcp")[0] == 401
            assert http_post(port, raw, known, path="/mcp")[0] == 400
        assert http_post(port, raw, MCP, path="/mcp%0A")[0] == 401  # "/mcp\n" to the router
        start = memory(pid)
        unknown = _concurrently(lambda: http_post(port, raw, MCP, path="/mcp")[0])
        after_unknown = memory(pid)
        counted = _concurrently(lambda: http_post(port, raw, known, path="/mcp")[0])
        after_known = memory(pid)
        try:
            anyio.run(_real_client, url, {})
        except Exception as exc:  # the SDK's task group wraps the client's error
            anonymous = exc
        else:
            pytest.fail("a client without a token was served")
        assert http_get(port, "/healthz")[0] == 200
    # The client surfaces the gate's JSON-RPC error to its caller.
    assert any("UNAUTHENTICATED: " in message for message in _messages(anonymous))
    assert names == list(TOOL_MODELS)  # a real client sees every tool
    assert content["rows"] == [["***"], ["***"]]  # and runs a query, masks applied
    assert unknown == [401] * 10 and counted == [400] * 10
    # Before the fix 10 such requests raised the server by about 250 MB.
    assert _grown(start, after_unknown) < 16, (start, after_unknown)
    assert _grown(start, after_known) < 48, (start, after_known)


# =========================================================================== F-a


def _runtime(root: Path, name: str, *, lock: bool = True) -> Path:
    """A runtime directory as a killed sandbox leaves it: spill files and an owner lock
    nobody holds."""
    path = root / name
    spill = path / "worker-1" / "source-marketing"
    spill.mkdir(parents=True)
    (spill / "duckdb_temp_storage-0.tmp").write_bytes(b"x" * 4096)
    if lock:
        (path / OWNER_LOCK).write_text("pid 1 start_time 1\n")
    return path


def test_fa_the_sweep_removes_only_abandoned_runtime_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    abandoned = _runtime(tmp_path, "warded-abandoned")
    held = _runtime(tmp_path, "warded-held")
    unmarked = _runtime(tmp_path, "warded-eval-x", lock=False)  # another warded-* directory
    other = _runtime(tmp_path, "elsewhere")  # not named warded-*
    (tmp_path / "warded-link").symlink_to(other, target_is_directory=True)
    (tmp_path / "warded-file").write_text("x")
    linked = _runtime(tmp_path, "warded-linked-lock", lock=False)
    (linked / OWNER_LOCK).symlink_to(other / OWNER_LOCK)
    holder = os.open(held / OWNER_LOCK, os.O_RDWR)  # its owner is alive
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        assert sweep_runtimes(tmp_path) == [abandoned]
    finally:
        os.close(holder)
    assert not abandoned.exists()
    assert all(p.exists() for p in (held, unmarked, other, linked, tmp_path / "warded-file"))
    assert sweep_runtimes(tmp_path) == [held]  # once its owner is gone
    uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: uid + 1)  # another user's directories
    foreign = _runtime(tmp_path, "warded-foreign")
    assert sweep_runtimes(tmp_path) == [] and foreign.exists()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the sandbox needs fork")
def test_fa_this_sandboxs_runtime_directory_holds_its_owner_lock() -> None:
    runtime = _Zygote._runtime  # this session's (tests/conftest.py keeps it open)
    assert runtime is not None
    lock = runtime / OWNER_LOCK
    assert lock.stat().st_mode & 0o777 == 0o600
    assert lock.read_text().startswith(f"pid {os.getpid()} start_time ")
    probe = os.open(lock, os.O_RDWR)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(probe)
    assert runtime not in sweep_runtimes(runtime.parent) and runtime.exists()


_KILLED_TOGETHER = """
import json, sys, time
from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.sandbox import _Zygote
from warded.service import Warded
from warded.types import Surface

app = Warded.from_project(sys.argv[1], environ={})
app.query_sql(Credentials(Surface.PYTHON, local_subject="ada"), QuerySqlRequest(sql="SELECT 1"))
(worker,) = app._components.sandbox._idle
spill = worker.spill / "source-marketing"
spill.mkdir()
(spill / "duckdb_temp_storage-0.tmp").write_bytes(b"x" * 4096)  # as DuckDB leaves it
print(json.dumps({
    "runtime": str(_Zygote._runtime), "zygote": _Zygote._shared.process.pid,
    "worker": worker.pid,
}), flush=True)
time.sleep(120)
"""

_NEXT = """
import json, sys
from pathlib import Path
from warded.service import Warded

app = Warded.from_project(sys.argv[1], environ={})
print(json.dumps({"left": Path(sys.argv[2]).exists()}), flush=True)
app.close()
"""


@pytest.mark.skipif(not Path("/proc/self").exists(), reason="needs /proc")
def test_fa_a_sandbox_killed_with_its_zygote_is_swept_by_the_next_one(
    tmp_path: Path, demo_data: Path
) -> None:
    project = project_copy(tmp_path)
    config = str(project / "warded.yaml")
    server = subprocess.Popen(
        [sys.executable, "-c", _KILLED_TOGETHER, config],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        cwd=project,
    )
    try:
        assert server.stdout is not None
        facts = json.loads(server.stdout.readline())
        # All at once, the zygote first so that nothing is left to clean up: a container
        # stop or a cgroup out-of-memory kill.
        for pid in (facts["zygote"], facts["worker"], server.pid):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
    finally:
        server.kill()
        server.wait(30)
    runtime = Path(facts["runtime"])
    assert (runtime / OWNER_LOCK).exists()
    assert list(runtime.rglob("duckdb_temp_storage-0.tmp"))  # left behind
    ours = _Zygote._runtime  # this session's: its owner (this process) is alive
    done = subprocess.run(
        [sys.executable, "-c", _NEXT, config, str(runtime)],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
        cwd=project,
    )
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {"left": False}
    assert not runtime.exists()
    assert ours is None or ours.exists()
