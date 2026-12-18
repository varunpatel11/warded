"""Helpers for tests that drive the HTTP surfaces: an ASGI application in process, or a
live ``warded serve`` in its own process over real sockets."""

from __future__ import annotations

import http.client
import select
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import anyio

from tests_paths import DEMO_DIR

__all__ = [
    "asgi_call",
    "asgi_scope",
    "http_get",
    "http_post",
    "memory",
    "project_copy",
    "send_chunked",
    "send_declared",
    "serve_subprocess",
    "status_line",
]


def asgi_scope(path: str, headers: dict[str, str], *, method: str = "POST") -> dict[str, Any]:
    """An ASGI HTTP scope, as uvicorn builds it."""
    return {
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


def asgi_call(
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

    anyio.run(api, asgi_scope(path, headers, method=method), receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    out_headers = {k.decode().lower(): v.decode() for k, v in start["headers"]}
    return start["status"], out_headers, body, read


def project_copy(tmp_path: Path) -> Path:
    """The demo project in ``tmp_path`` (its data linked, not copied)."""
    project = tmp_path / "project"
    project.mkdir()
    for name in ("warded.yaml", "sources.yaml", "policies.yaml"):
        shutil.copy(DEMO_DIR / name, project / name)
    shutil.copytree(DEMO_DIR / "models", project / "models")
    (project / "data").symlink_to(DEMO_DIR / "data", target_is_directory=True)
    return project


@contextmanager
def serve_subprocess(project: Path, log: Path, *surface: str) -> Iterator[tuple[int, int]]:
    """``warded serve <surface...>`` in its own process; yields its pid and port once
    ``/healthz`` answers. ``surface`` is ``("rest",)`` or ``("mcp", "--transport",
    "http")``."""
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
        *surface,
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
                status, _ = http_get(port, "/healthz")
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


def http_get(port: int, path: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request("GET", path, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def http_post(
    port: int, body: bytes, headers: dict[str, str], path: str = "/v1/query/sql"
) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    try:
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def status_line(sock: socket.socket) -> int:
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


def send_declared(port: int, size: int, path: str = "/v1/query/sql") -> int:
    """Declare a ``size``-byte body and read the answer before sending any of it: the
    server must answer from the headers alone."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        head = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Type: application/json\r\nContent-Length: {size}\r\n\r\n"
        )
        sock.sendall(head.encode())
        return status_line(sock)


def send_chunked(
    port: int, size: int, chunk: int = 64 * 1024, path: str = "/v1/query/sql"
) -> tuple[int, int]:
    """Stream a chunked body until the server answers: ``(status, bytes sent)``."""
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        head = (
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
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
        return status_line(sock), sent


def memory(pid: int) -> dict[str, int]:
    """Resident memory of ``pid`` in KiB: current (VmRSS) and peak (VmHWM)."""
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name in ("VmRSS", "VmHWM"):
            fields[name] = int(value.split()[0])
    return fields
