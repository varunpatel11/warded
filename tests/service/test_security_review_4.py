"""Regressions for the fourth security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 7.

M1. A REST request body is limited before it is read, and credentials are checked from
    the headers before any body is parsed.
F1. DuckDB spills only into a sandbox worker's private directory, at most
    limits.max_spill_mb, and nothing is left behind however the worker stops.
F3. A PIVOT or UNPIVOT statement nested in a query, and any assertion SQLGlot's own
    analysis fails on caller SQL, end in UNSUPPORTED_SQL, never INTERNAL_ERROR.
F4. An idle worker holds at most a quarter of max_memory_mb (at least 128 MiB) and serves
    at most 1,000 calls.
F5. The deadline starts when the call enters, and starting a worker is bounded by it and
    by the memory limit.
F6. The zygote stops when the last sandbox closes.
"""

from __future__ import annotations

import contextlib
import dataclasses
import http.client
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import threading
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
from warded.config.models import DuckDBSource, FederationConfig, LimitsConfig
from warded.connectors import create_connector
from warded.context import CallContext, Credentials
from warded.contracts import ExplainQueryRequest, QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.exec.federation import FederationEngine
from warded.sandbox import _Zygote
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


# =========================================================================== F1

SPILLING = (
    "SELECT count(*) FROM (SELECT DISTINCT a.date, b.date, c.date, a.campaign_id"
    " FROM ad_spend_daily a, ad_spend_daily b, ad_spend_daily c) t"
)


def _spill_config(demo_config: LoadedConfig, **limits: Any) -> LoadedConfig:
    """The demo with a 256 MB worker and its DuckDB source at DuckDB's smallest budget."""
    config = with_project(demo_config, limits={"max_memory_mb": 256, **limits})
    sources = [
        s.model_copy(update={"memory_limit_mb": 64}) if s.type == "duckdb" else s
        for s in config.sources.sources
    ]
    return dataclasses.replace(
        config, sources=config.sources.model_copy(update={"sources": sources})
    )


def _rows(app: Warded, who: str, sql: str, source: str | None = None) -> list[list[object]]:
    return app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source)).rows


def _wait_until(done: Callable[[], bool], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not done():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.02)


def test_f1_spill_files_stay_in_the_workers_directory_and_under_the_cap(
    make_app: Make, demo_config: LoadedConfig, demo_data: Path
) -> None:
    app, _ = make_app(config=_spill_config(demo_config, max_spill_mb=32))
    runtime = _Zygote._runtime
    zygote = _Zygote._shared
    assert runtime is not None and zygote is not None
    assert runtime.stat().st_mode & 0o777 == 0o700
    cwd = Path(os.readlink(f"/proc/{zygote.process.pid}/cwd"))  # the workers' too
    strays = [demo_data / "marketing.duckdb.tmp", cwd / ".tmp"]  # DuckDB's defaults
    seen: set[str] = set()
    peak = [0]  # the most spilled at any one time
    stray: set[str] = set()
    stop = threading.Event()

    def watch() -> None:
        while not stop.is_set():
            total = 0
            for path in runtime.rglob("*"):
                with contextlib.suppress(OSError):
                    if path.is_file():
                        seen.add(str(path.relative_to(runtime)))
                        total += path.stat().st_size
            peak[0] = max(peak[0], total)
            stray.update(str(p) for p in strays if p.exists())
            time.sleep(0.005)

    watcher = threading.Thread(target=watch)
    watcher.start()
    try:
        error = _error(app, "ada", SPILLING, "marketing")
    finally:
        stop.set()
        watcher.join()
    # The spill cap, not the 256 MB worker limit, stopped it (DuckDB's own error). The
    # worker's 32 MB are split over the DuckDB source and the federation engine.
    assert error.code is ErrorCode.RESULT_TOO_LARGE
    assert error.details["source"] == "marketing", error.details
    sandbox = app._components.sandbox
    assert sandbox is not None and sandbox._spec.config.project.limits.max_spill_mb == 16
    assert seen, "the query did not spill"
    assert all(re.fullmatch(r"worker-[^/]+/source-marketing/[^/]+", key) for key in seen), seen
    assert 0 < peak[0] <= 16 * 1000 * 1000
    assert not stray
    app.close()
    assert list(runtime.glob("worker-*")) == []  # every worker's files are gone


def test_f1_a_stopped_or_killed_worker_leaves_no_spill_files(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=_spill_config(demo_config, max_spill_mb=32))
    sandbox = app._components.sandbox
    assert sandbox is not None
    assert _rows(app, "ada", "SELECT 1 AS x") == [[1]]
    (worker,) = sandbox._idle
    spill = worker.spill
    assert spill is not None and spill.parent == _Zygote._runtime
    assert spill.stat().st_mode & 0o777 == 0o700
    leftover = spill / "source-marketing" / "duckdb_temp_storage-0.tmp"  # as DuckDB leaves it
    leftover.parent.mkdir()
    leftover.write_bytes(b"x" * 4096)
    os.kill(worker.pid, signal.SIGKILL)  # stopped by something else: the OOM killer
    _wait_until(lambda: not worker.alive())
    assert _rows(app, "ada", "SELECT 2 AS x") == [[2]]  # a new worker, not the dead one
    _wait_until(lambda: not spill.exists())
    # a worker the server stops at the deadline loses its directory as well
    slow, _ = make_app(config=_spill_config(demo_config, request_timeout_s=0.5))
    assert _rows(slow, "ada", "SELECT 1 AS x") == [[1]]
    slow_sandbox = slow._components.sandbox
    assert slow_sandbox is not None
    (busy,) = slow_sandbox._idle
    busy_spill = busy.spill
    assert busy_spill is not None
    sql = "SELECT 1 AS x WHERE 1 IN (" + ",".join(["1"] * 45_000) + ")"
    with pytest.raises(WardedError) as exc:
        slow.explain_query(as_("ada"), ExplainQueryRequest(sql=sql))
    assert exc.value.code is ErrorCode.TIMEOUT
    _wait_until(lambda: not busy_spill.exists())


_SERVER_DIES = """
import json, os, signal, sys, threading, time
from warded.context import Credentials
from warded.contracts import ExplainQueryRequest
from warded.sandbox import _Zygote
from warded.service import Warded
from warded.types import Surface

app = Warded.from_project(sys.argv[1], environ={})
who = Credentials(surface=Surface.PYTHON, local_subject="ada")
sql = "SELECT 1 AS x WHERE 1 IN (" + ",".join(["1"] * 45000) + ")"
call = lambda: app.explain_query(who, ExplainQueryRequest(sql=sql))
threading.Thread(target=call, daemon=True).start()
sandbox = app._components.sandbox
while not sandbox._busy:
    time.sleep(0.01)
time.sleep(0.3)  # the worker is analysing the SQL: about 3 s more
worker = next(iter(sandbox._busy))
print(json.dumps({
    "runtime": str(_Zygote._runtime), "spill": str(worker.spill),
    "zygote": _Zygote._shared.process.pid, "worker": worker.pid,
}), flush=True)
os.kill(os.getpid(), signal.SIGKILL)
"""


@pytest.mark.skipif(not Path("/proc/self").exists(), reason="needs /proc")
def test_f1_the_zygote_cleans_up_when_the_server_dies(tmp_path: Path, demo_data: Path) -> None:
    project = _project_copy(tmp_path)
    server = subprocess.Popen(
        [sys.executable, "-c", _SERVER_DIES, str(project / "warded.yaml")],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        cwd=project,
    )
    out, _ = server.communicate(timeout=120)
    assert server.returncode == -signal.SIGKILL
    died = time.monotonic()
    facts = json.loads(out.strip().splitlines()[-1])
    runtime, spill = Path(facts["runtime"]), Path(facts["spill"])
    assert spill.parent == runtime
    # The zygote stops the busy worker (its analysis had seconds left), removes the
    # runtime directory and exits.
    _wait_until(lambda: not Path(f"/proc/{facts['worker']}").exists(), timeout=15)
    assert time.monotonic() - died < 1.5
    _wait_until(lambda: not runtime.exists(), timeout=15)
    _wait_until(lambda: not Path(f"/proc/{facts['zygote']}").exists(), timeout=15)


def test_f1_duckdb_spills_only_where_it_is_told(
    tmp_path: Path, demo_data: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import duckdb

    monkeypatch.chdir(tmp_path)  # DuckDB's default for in-memory databases is ./.tmp
    db = tmp_path / "m.duckdb"
    shutil.copy(demo_data / "marketing.duckdb", db)
    source = DuckDBSource(name="m", type="duckdb", path=str(db), memory_limit_mb=64)
    limits = LimitsConfig(max_spill_mb=8)
    settings = (
        "SELECT current_setting('temp_directory') AS t,"
        " current_setting('max_temp_directory_size') AS m"
    )
    with duckdb.connect(":memory:", config={"max_temp_directory_size": "8MB"}) as reference:
        eight_mb = reference.execute(settings).fetchall()[0][1]

    def query(connector: Any, sql: str) -> list[tuple[object, ...]]:
        return list(connector.execute(sql, max_rows=10, timeout_s=30).rows)

    plain = create_connector(source, project_dir=tmp_path, limits=limits)
    try:  # outside a sandbox worker: no spilling at all
        assert query(plain, settings)[0][0] == ""
        with pytest.raises(WardedError) as off:
            query(plain, SPILLING)
        assert off.value.code is ErrorCode.RESULT_TOO_LARGE
    finally:
        plain.close()
    worker_dir = tmp_path / "worker"
    worker_dir.mkdir()
    spilling = create_connector(source, project_dir=tmp_path, limits=limits, spill_dir=worker_dir)
    try:  # in a worker: into its own directory, at most max_spill_mb
        assert query(spilling, settings)[0] == (str(worker_dir / "source-m"), eight_mb)
        with pytest.raises(WardedError) as capped:
            query(spilling, SPILLING)
        assert capped.value.code is ErrorCode.RESULT_TOO_LARGE
    finally:
        spilling.close()
    generated = (
        "SELECT count(*) FROM (SELECT DISTINCT md5(range::VARCHAR) AS s"
        " FROM range(3000000) ORDER BY s)"
    )
    engine_config = FederationConfig(memory_limit_mb=64, threads=1)
    with FederationEngine(engine_config, spill_dir=worker_dir, max_spill_mb=8) as engine:
        where = engine.run(settings, max_rows=1, timeout_s=10).rows[0]
        assert str(where[0]).startswith(str(worker_dir / "federation-")) and where[1] == eight_mb
        with pytest.raises(WardedError) as hub:
            engine.run(generated, max_rows=1, timeout_s=30)
        assert hub.value.code is ErrorCode.RESULT_TOO_LARGE
    with FederationEngine(engine_config) as engine:
        assert engine.run(settings, max_rows=1, timeout_s=10).rows[0][0] == ""
    assert not (tmp_path / ".tmp").exists() and not (tmp_path / "m.duckdb.tmp").exists()
    assert sorted(p.name for p in worker_dir.iterdir()) == []  # DuckDB removed its own


# =========================================================================== F5


class _SlowResolver:
    """Fault injection: identity resolution that takes ``delay`` seconds."""

    def __init__(self, inner: Any, delay: float) -> None:
        self.inner, self.delay = inner, delay

    def resolve(self, credentials: Credentials) -> Any:
        time.sleep(self.delay)
        return self.inner.resolve(credentials)


def test_f5_the_deadline_counts_from_the_calls_entry(
    make_app: Make, demo_config: LoadedConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sink = make_app(config=with_project(demo_config, limits={"request_timeout_s": 1.0}))
    sandbox = app._components.sandbox
    assert sandbox is not None
    seen: list[CallContext] = []
    real_run = sandbox.run

    def spy(tool: str, request: Any, ctx: CallContext) -> Any:
        seen.append(ctx)
        return real_run(tool, request, ctx)

    monkeypatch.setattr(sandbox, "run", spy)
    real = app._resolver
    app._resolver = _SlowResolver(real, 0.3)  # type: ignore[assignment]
    entered = time.monotonic()
    assert _rows(app, "ada", "SELECT 1 AS x") == [[1]]
    (ctx,) = seen
    # the clock started before identity was resolved, and the budget is the configured one
    assert entered <= ctx.started_at < entered + 0.3
    assert ctx.deadline == pytest.approx(ctx.started_at + 1.0)
    # a call that spends its whole budget before the body is refused, and audited
    app._resolver = _SlowResolver(real, 1.1)  # type: ignore[assignment]
    error = _error(app, "ada", "SELECT 1 AS x")
    assert (error.code, error.details) == (ErrorCode.TIMEOUT, {"stage": "request"})
    assert len(seen) == 1  # no worker was asked
    event = sink.events[-1]
    assert event.error_code is ErrorCode.TIMEOUT and event.principal is not None


@contextmanager
def _stand_in_workers(monkeypatch: pytest.MonkeyPatch, script: str) -> Iterator[list[Any]]:
    """Workers that never report ready: ``_Zygote.fork`` starts ``script`` instead."""
    started: list[subprocess.Popen[bytes]] = []
    peers: list[socket.socket] = []

    def fork(self: Any, payload: bytes, *, deadline: float) -> tuple[int, socket.socket]:
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        peers.append(theirs)  # kept open: the stand-in never answers, never hangs up
        process = subprocess.Popen([sys.executable, "-c", script])
        started.append(process)
        return process.pid, ours

    monkeypatch.setattr(_Zygote, "fork", fork)
    try:
        yield started
    finally:
        for process in started:
            process.kill()
            process.wait()
        for peer in peers:
            peer.close()


@pytest.mark.skipif(not Path("/proc/self").exists(), reason="needs /proc")
def test_f5_starting_a_worker_is_bounded_by_the_deadline_and_the_memory_limit(
    make_app: Make, demo_config: LoadedConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, sink = make_app(config=with_project(demo_config, limits={"request_timeout_s": 0.5}))
    with _stand_in_workers(monkeypatch, "import time; time.sleep(60)") as started:
        entered = time.monotonic()
        error = _error(app, "ada", "SELECT 1 AS x")
        elapsed = time.monotonic() - entered
        assert (error.code, error.details) == (ErrorCode.TIMEOUT, {"stage": "sandbox"})
        assert elapsed < 0.5 + 0.5 + 2.0  # the deadline and the grace, not 60 s
        assert started[0].poll() is not None  # the stand-in was stopped
    assert sink.events[-1].error_code is ErrorCode.TIMEOUT
    roomy, _ = make_app(config=with_project(demo_config, limits={"request_timeout_s": 30}))
    sandbox = roomy._components.sandbox
    assert sandbox is not None
    monkeypatch.setattr(sandbox, "_rss_limit", 64 * 1024 * 1024)
    grows = "import time; ballast = b'x' * (160 << 20); time.sleep(60)"
    with _stand_in_workers(monkeypatch, grows) as started:
        entered = time.monotonic()
        error = _error(roomy, "ada", "SELECT 1 AS x")
        assert error.code is ErrorCode.INTERNAL_ERROR
        assert time.monotonic() - entered < 10  # stopped by the watchdog, not the deadline
        assert started[0].poll() is not None


# =========================================================================== F4


def test_f4_idle_workers_are_retired_above_a_quarter_of_the_limit_or_after_many_calls(
    make_app: Make, demo_config: LoadedConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from warded import sandbox as sandbox_module

    mib = 1024 * 1024
    app, _ = make_app()  # max_memory_mb 1,024
    sandbox = app._components.sandbox
    assert sandbox is not None and sandbox.idle_limit == 256 * mib
    small, _ = make_app(config=with_project(demo_config, limits={"max_memory_mb": 256}))
    small_sandbox = small._components.sandbox
    assert small_sandbox is not None and small_sandbox.idle_limit == 128 * mib  # the floor
    # an ordinary worker is kept: about 50 MiB after SQLite, 100 MiB after DuckDB
    assert _rows(app, "mo", "SELECT count(*) AS n FROM campaigns", "marketing") == [[8]]
    (kept,) = sandbox._idle
    rss = kept.rss()
    assert rss is not None and rss < sandbox.idle_limit
    # a worker a call left above the idle limit is retired, not kept
    monkeypatch.setattr(sandbox, "_idle_limit", rss - 1)
    assert _rows(app, "mo", "SELECT count(*) AS n FROM campaigns", "marketing") == [[8]]
    assert sandbox._idle == [] and not kept.alive()
    monkeypatch.setattr(sandbox, "_idle_limit", 256 * mib)
    # and so is one that has served _MAX_CALLS calls
    monkeypatch.setattr(sandbox_module, "_MAX_CALLS", 3)
    idle: list[list[int]] = []
    for _ in range(4):
        assert _rows(app, "ana", "SELECT 1 AS x") == [[1]]
        idle.append([w.pid for w in sandbox._idle])
    first = idle[0]
    assert idle[1] == first and idle[2] == []  # retired after its third call
    assert len(idle[3]) == 1 and idle[3] != first  # the next call started a new one
