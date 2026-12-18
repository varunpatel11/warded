"""Regressions for the fourth security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 7.

M1. A REST request body is limited before it is read, and credentials are checked from
    the headers before any body is parsed.
F3. A PIVOT or UNPIVOT statement nested in a query, and any assertion SQLGlot's own
    analysis fails on caller SQL, end in UNSUPPORTED_SQL, never INTERNAL_ERROR.
"""

from __future__ import annotations

import http.client
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import anyio
import pytest
from fastapi.testclient import TestClient
from sqlglot import exp

from support.project import DEMO_TOKENS, with_project
from tests_paths import DEMO_DIR
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.context import Credentials
from warded.contracts import ExplainQueryRequest, QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.service import Warded, _unexpected_error, serve_contained
from warded.surfaces import rest
from warded.surfaces.mcp_server import build_http_app
from warded.types import Surface

Make = Callable[..., tuple[Warded, MemorySink]]


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


def _error(app: Warded, who: str, sql: str, source: str | None = None) -> WardedError:
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source))
    return exc.value


LIMIT = 64 * 1024
"""``limits.max_request_bytes`` of the in-process tests."""


def bearer(subject: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {DEMO_TOKENS[subject]}"}


@pytest.fixture
def limited(make_app: Make, demo_config: LoadedConfig) -> tuple[Warded, MemorySink]:
    return make_app(config=with_project(demo_config, limits={"max_request_bytes": LIMIT}))


def _sql_body(size: int) -> bytes:
    """A query_sql body of exactly ``size`` bytes: one long SQL comment."""
    head, tail = b'{"sql": "SELECT 1 -- ', b'", "source": "shop"}'
    return head + b"x" * (size - len(head) - len(tail)) + tail


# =========================================================================== M1


def test_m1_the_default_limit_follows_max_sql_chars(demo_config: LoadedConfig) -> None:
    limits = demo_config.project.limits
    assert limits.max_request_bytes is None
    assert limits.request_body_limit == 1 << 20  # max(1 MiB, 8 x 100,000)
    wide = with_project(demo_config, limits={"max_sql_chars": 500_000}).project.limits
    assert wide.request_body_limit == 4_000_000
    set_ = with_project(demo_config, limits={"max_request_bytes": 5_000}).project.limits
    assert set_.request_body_limit == 5_000


def _asgi(
    api: Any, path: str, chunks: Iterator[bytes], headers: dict[str, str], *, method: str = "POST"
) -> tuple[int, dict[str, str], bytes, int]:
    """Drive the ASGI app directly: ``(status, headers, body, chunks read)``. The body
    is offered one chunk per ``receive`` call, so the count shows how much was read."""
    read = 0

    async def receive() -> dict[str, Any]:
        nonlocal read
        chunk = next(chunks, None)
        if chunk is None:
            return {"type": "http.request", "body": b"", "more_body": False}
        read += 1
        return {"type": "http.request", "body": chunk, "more_body": True}

    sent: list[dict[str, Any]] = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
        "state": {},
    }
    anyio.run(api, scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    out_headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    return start["status"], out_headers, body, read


def _endless(chunk: int = 16 * 1024, total: int = 8 << 20) -> Iterator[bytes]:
    yield b'{"sql": "SELECT 1 -- '
    for _ in range(total // chunk):
        yield b"x" * chunk


@pytest.mark.parametrize("who", [None, "ana"])
def test_m1_a_declared_body_over_the_limit_is_refused_before_it_is_read(
    limited: tuple[Warded, MemorySink], who: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sink = limited
    parsed: list[bytes] = []
    real_parse = rest._json_object

    def spy(raw: bytes, content_type: str | None) -> dict[str, Any] | None:
        parsed.append(raw)
        return real_parse(raw, content_type)

    monkeypatch.setattr(rest, "_json_object", spy)
    api = rest.create_app(app)
    headers = {"content-type": "application/json", "content-length": str(8 << 20)}
    headers.update(bearer(who) if who else {})
    status, out, body, read = _asgi(api, "/v1/query/sql", _endless(), headers)
    assert (status, read, parsed) == (413, 0, [])  # not a byte of the body was read
    assert out["connection"] == "close"
    detail = json.loads(body)
    assert detail["code"] == "INVALID_REQUEST"
    assert detail["details"] == {"limit": "max_request_bytes", "max_request_bytes": LIMIT}
    (event,) = sink.events  # audited, with the principal when the token is valid
    assert (event.tool, event.surface, event.error_code) == (
        "query_sql",
        "rest",
        ErrorCode.INVALID_REQUEST,
    )
    assert (event.principal.subject if event.principal else None) == who
    assert event.sql_fingerprint is None and event.sql is None  # nothing was parsed
    assert detail["query_id"] == event.query_id


@pytest.mark.parametrize("who", [None, "ana"])
def test_m1_a_chunked_body_is_cut_off_at_the_limit(
    limited: tuple[Warded, MemorySink], who: str | None
) -> None:
    app, sink = limited
    api = rest.create_app(app)
    headers = {"content-type": "application/json", "transfer-encoding": "chunked"}
    headers.update(bearer(who) if who else {})
    status, out, body, read = _asgi(api, "/v1/query/sql", _endless(chunk=16 * 1024), headers)
    assert status == 413 and out["connection"] == "close"
    assert json.loads(body)["details"]["max_request_bytes"] == LIMIT
    assert read <= LIMIT // (16 * 1024) + 2  # stops at the first chunk past the limit
    (event,) = sink.events
    assert event.error_code is ErrorCode.INVALID_REQUEST and event.sql_fingerprint is None
    assert (event.principal.subject if event.principal else None) == who


def test_m1_the_limit_covers_every_route(limited: tuple[Warded, MemorySink]) -> None:
    app, sink = limited
    api = rest.create_app(app)
    big = {"content-length": str(LIMIT + 1), **bearer("mo")}
    status, _, _, read = _asgi(api, "/v1/whoami", iter([]), big, method="GET")
    assert (status, read) == (413, 0)
    assert sink.events[-1].tool == "whoami"  # a tool route: audited
    count = len(sink.events)
    status, _, _, _ = _asgi(api, "/healthz", iter([]), big, method="GET")
    assert status == 413 and len(sink.events) == count  # not a tool: not audited


def test_m1_a_body_within_the_limit_still_runs(limited: tuple[Warded, MemorySink]) -> None:
    app, sink = limited
    client = TestClient(rest.create_app(app))
    response = client.post(
        "/v1/query/sql", content=_sql_body(LIMIT), headers={**bearer("ana")}
    )  # exactly at the limit; no content type is read as JSON, as FastAPI does
    assert response.status_code == 200, response.text
    assert response.json()["rows"] == [[1]]
    over = client.post("/v1/query/sql", content=_sql_body(LIMIT + 1), headers=bearer("ana"))
    assert over.status_code == 413
    assert sink.events[-1].error_code is ErrorCode.INVALID_REQUEST


def test_m1_credentials_are_checked_before_the_body_is_parsed(
    limited: tuple[Warded, MemorySink],
) -> None:
    app, sink = limited
    client = TestClient(rest.create_app(app))
    body = {"sql": "SELECT email FROM customers WHERE name = 'Jane'", "bogus": 1}
    wrong = client.post("/v1/query/sql", json=body, headers={"Authorization": "Bearer nope"})
    # the arguments are invalid, but an unknown caller learns only that it is unknown
    assert wrong.status_code == 401 and wrong.json()["code"] == "UNAUTHENTICATED"
    (event,) = sink.events
    assert event.principal is None and event.error_code is ErrorCode.UNAUTHENTICATED
    assert event.sql_fingerprint is not None and "Jane" not in (event.sql or "")
    nested = b"[" * 200_000 + b"]" * 200_000  # nested past the JSON parser's own limit
    deep = client.post("/v1/query/sql", content=nested[: LIMIT - 1] + b"]", headers=bearer("ana"))
    assert deep.status_code == 400 and deep.json()["code"] == "INVALID_REQUEST"
    text = client.post(
        "/v1/query/sql",
        content=json.dumps({"sql": "SELECT 1"}),
        headers={**bearer("ana"), "Content-Type": "text/plain"},
    )
    assert text.status_code == 400  # as before: only JSON media types are read as JSON


def test_m1_mcp_over_http_has_the_same_limit(limited: tuple[Warded, MemorySink]) -> None:
    app, sink = limited
    http_app = build_http_app(app)
    headers = {
        **bearer("mo"),
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
        "Content-Type": "application/json",
    }
    with TestClient(http_app, base_url="http://127.0.0.1:8790") as client:
        response = client.post("/mcp", content=_sql_body(LIMIT + 1), headers=headers)
    assert response.status_code == 413
    assert sink.events == []  # refused by the transport before any tool ran


def test_m1_uvicorn_runs_with_bounded_headers_and_connections(
    monkeypatch: pytest.MonkeyPatch, demo_config: LoadedConfig
) -> None:
    import uvicorn

    from warded.surfaces import serving

    seen: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: seen.update(kwargs))
    serving.serve(object(), host="h", port=1, server=demo_config.project.server, log_level="info")  # type: ignore[arg-type]
    assert seen["http"] == "h11"
    assert seen["h11_max_incomplete_event_size"] == 16 * 1024
    assert seen["limit_concurrency"] == demo_config.project.server.max_connections == 64


# --------------------------------------------------------------------------- live server


def _project_copy(tmp_path: Path) -> Path:
    """The demo project in ``tmp_path`` (its data linked, not copied)."""
    project = tmp_path / "project"
    project.mkdir()
    for name in ("warded.yaml", "sources.yaml", "policies.yaml"):
        shutil.copy(DEMO_DIR / name, project / name)
    shutil.copytree(DEMO_DIR / "models", project / "models")
    (project / "data").symlink_to(DEMO_DIR / "data", target_is_directory=True)
    return project


@contextmanager
def _rest_server(project: Path, log: Path) -> Iterator[tuple[int, int]]:
    """``warded serve rest`` in its own process; yields its pid and port."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    command = [
        sys.executable,
        "-c",
        "from warded.surfaces.cli import main; main()",
        "-c",
        str(project / "warded.yaml"),
        "serve",
        "rest",
        "--port",
        str(port),
    ]
    with log.open("wb") as out:
        server = subprocess.Popen(command, stdout=out, stderr=out, cwd=project)
    try:
        deadline = time.monotonic() + 60
        while True:
            assert server.poll() is None, log.read_text()
            assert time.monotonic() < deadline, log.read_text()
            try:
                status, _ = _get(port, "/healthz")
                if status == 200:
                    break
            except OSError:
                time.sleep(0.1)
        yield server.pid, port
    finally:
        server.terminate()
        try:
            server.wait(20)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()


def _get(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _post(port: int, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("POST", "/v1/query/sql", body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _status_line(sock: socket.socket) -> int:
    data = b""
    while b"\r\n" not in data:
        try:
            chunk = sock.recv(4096)
        except ConnectionResetError:  # closed with unread bytes still in flight
            break
        if not chunk:
            break
        data += chunk
    return int(data.split(b" ", 2)[1])


def _send_declared(port: int, size: int) -> int:
    """Declare a ``size``-byte body and read the answer before sending any of it: the
    server must answer from the headers alone."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        head = (
            "POST /v1/query/sql HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: application/json\r\nContent-Length: {size}\r\n\r\n"
        )
        sock.sendall(head.encode())
        return _status_line(sock)


def _send_chunked(port: int, size: int, chunk: int = 64 * 1024) -> tuple[int, int]:
    """Stream a chunked body until the server answers: ``(status, bytes sent)``."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        head = (
            "POST /v1/query/sql HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            "Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        sock.sendall(head.encode())
        sent = 0
        while sent < size:
            readable, _, _ = select.select([sock], [], [], 0)
            if readable:
                break
            try:
                sock.sendall(f"{chunk:x}\r\n".encode() + b"x" * chunk + b"\r\n")
            except OSError:  # the server closed the connection after answering
                break
            sent += chunk
            time.sleep(0.002)
        return _status_line(sock), sent


def _memory(pid: int) -> dict[str, int]:
    """Resident memory of ``pid`` in KiB: current (VmRSS) and peak (VmHWM)."""
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("VmRSS", "VmHWM"):
            fields[name] = int(value.split()[0])
    return fields


@pytest.mark.skipif(not Path("/proc/self/status").exists(), reason="needs /proc")
def test_m1_server_memory_does_not_grow_with_the_body(tmp_path: Path, demo_data: Path) -> None:
    project = _project_copy(tmp_path)
    small = json.dumps({"sql": "SELECT 1", "source": "shop"}).encode()
    auth = {"Content-Type": "application/json", **bearer("ana")}
    with _rest_server(project, tmp_path / "server.log") as (pid, port):
        for _ in range(3):  # warm every path a refusal takes before measuring
            assert _post(port, small, {"Content-Type": "application/json"})[0] == 401
            assert _post(port, small, auth)[0] == 200
            assert _send_declared(port, (1 << 20) + 1) == 413
            assert _send_chunked(port, 2 << 20)[0] == 413
        before = _memory(pid)
        sizes = (4 << 20, 8 << 20, 16 << 20)
        for size in sizes:
            assert _send_declared(port, size) == 413  # answered from the headers
            status, sent = _send_chunked(port, size)
            assert status == 413 and sent < 4 << 20  # it stopped reading at ~1 MiB
        after = _memory(pid)
        status, body = _post(port, small, auth)  # the server still serves
        assert status == 200 and json.loads(body)["rows"] == [[1]]
    # Before the fix the server parsed every body: 16 MiB raised its peak by about
    # 50 MiB. Now neither the current nor the peak resident memory grows with the body.
    assert after["VmHWM"] - before["VmHWM"] < 4 * 1024, (before, after)
    assert after["VmRSS"] - before["VmRSS"] < 4 * 1024, (before, after)
    assert os.path.exists(project / ".warded" / "audit.jsonl")


# =========================================================================== F3


@pytest.mark.parametrize(
    ("who", "source", "sql", "construct"),
    [
        ("mo", "marketing", "SELECT * FROM (PIVOT campaigns ON region USING count(*)) p", "PIVOT"),
        ("mo", "marketing", "SELECT * FROM (PIVOT campaigns ON region USING count(*))", "PIVOT"),
        (
            "mo",
            "marketing",
            "WITH p AS (PIVOT campaigns ON region USING count(*)) SELECT * FROM p",
            "PIVOT",
        ),
        (
            "mo",
            "marketing",
            "SELECT (SELECT count(*) FROM (PIVOT campaigns ON region USING count(*)) x) AS n",
            "PIVOT",
        ),
        (
            "mo",
            "marketing",
            "SELECT * FROM (UNPIVOT (SELECT 1 AS a, 2 AS b) ON a, b INTO NAME k VALUE v) u",
            "UNPIVOT",
        ),
        (
            "ada",
            None,
            "SELECT * FROM (PIVOT marketing.campaigns ON region USING count(*)) p",
            "PIVOT",
        ),
    ],
)
def test_f3_a_nested_pivot_statement_is_unsupported(
    make_app: Make, who: str, source: str | None, sql: str, construct: str
) -> None:
    app, sink = make_app()
    error = _error(app, who, sql, source)
    assert error.code is ErrorCode.UNSUPPORTED_SQL, error.message
    assert error.details == {"construct": construct}
    assert sink.events[-1].error_code is ErrorCode.UNSUPPORTED_SQL
    with pytest.raises(WardedError) as explained:
        app.explain_query(as_(who), ExplainQueryRequest(sql=sql, source=source))
    assert explained.value.code is ErrorCode.UNSUPPORTED_SQL
    # a PIVOT statement on its own is still refused as a statement that is not a query
    alone = _error(app, "mo", "PIVOT campaigns ON region USING count(*)", "marketing")
    assert alone.code is ErrorCode.WRITE_DENIED


def _sqlglot_assertion() -> AssertionError:
    try:
        exp.Literal.number(1).assert_is(exp.Select)  # fails inside SQLGlot
    except AssertionError as error:
        return error
    raise AssertionError("expected SQLGlot to assert")  # pragma: no cover


def test_f3_an_assertion_inside_sqlglot_is_unsupported_sql_and_ours_stays_internal() -> None:
    mapped = _unexpected_error("query_sql", "q1", _sqlglot_assertion())
    assert mapped.code is ErrorCode.UNSUPPORTED_SQL
    assert mapped.details == {"construct": "analysis"}
    ours = _own_assertion()
    assert _unexpected_error("query_sql", "q2", ours).code is ErrorCode.INTERNAL_ERROR


def _own_assertion() -> AssertionError:
    try:
        raise AssertionError("an invariant of warded itself")
    except AssertionError as error:
        return error


def _binder_that_trips_sqlglot(*args: object, **kwargs: object) -> object:
    exp.Literal.number(1).assert_is(exp.Select)
    raise AssertionError("unreachable")  # pragma: no cover


def test_f3_sqlglot_assertions_map_in_the_server_and_in_workers(make_app: Make) -> None:
    # Fault injection: a binder whose SQLGlot call asserts, as the PIVOT did. In this
    # process (the double disables the sandbox) the service frame maps it ...
    app, sink = make_app(bind=_binder_that_trips_sqlglot)
    error = _error(app, "ana", "SELECT id FROM orders", "shop")
    assert (error.code, error.details) == (ErrorCode.UNSUPPORTED_SQL, {"construct": "analysis"})
    assert sink.events[-1].error_code is ErrorCode.UNSUPPORTED_SQL
    # ... and so does a worker answering the same call (warded.sandbox.worker_main).
    message = {
        "tool": "query_sql",
        "request": {"sql": "SELECT id FROM orders", "source": "shop"},
        "query_id": "q3",
        "principal": {
            "subject": "ana",
            "roles": ["analyst"],
            "display_name": None,
            "groups": [],
            "attributes": {"region": "EMEA"},
            "auth_method": "local",
        },
        "role": "analyst",
        "surface": "python",
        "remaining_s": 10.0,
    }
    reply = serve_contained(app, json.dumps(message).encode())
    assert reply["error"]["code"] == "UNSUPPORTED_SQL"  # type: ignore[index,call-overload]


# =========================================================================== F6

_LIFECYCLE = """
import json, sys
from warded.sandbox import _Zygote
from warded.service import Warded

first = Warded.from_project(sys.argv[1], environ={})
second = Warded.from_project(sys.argv[1], environ={})
zygote = _Zygote._shared
first.close()
after_first = zygote.process.poll() is None and _Zygote._shared is zygote
second.close()
stopped = zygote.process.poll()
third = Warded.from_project(sys.argv[1], environ={})  # a later service starts a new one
restarted = _Zygote._shared is not None and _Zygote._shared is not zygote
third.close()
print(json.dumps({
    "after_first": after_first, "stopped": stopped, "restarted": restarted,
    "users": _Zygote._users, "left": _Zygote._shared is None,
    "pids": [zygote.process.pid],
}))
"""


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the sandbox needs fork")
def test_f6_the_zygote_stops_when_the_last_service_closes(tmp_path: Path, demo_data: Path) -> None:
    # A fresh process: this test session keeps its own zygote running (tests/conftest.py).
    project = _project_copy(tmp_path)
    done = subprocess.run(
        [sys.executable, "-c", _LIFECYCLE, str(project / "warded.yaml")],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
        cwd=project,
    )
    facts = json.loads(done.stdout.strip().splitlines()[-1])
    assert facts["after_first"] is True  # still serving the second service
    assert facts["stopped"] is not None  # exited when the last service closed
    assert facts["restarted"] is True
    assert facts["users"] == 0 and facts["left"] is True
    for pid in facts["pids"]:
        assert not Path(f"/proc/{pid}").exists()
