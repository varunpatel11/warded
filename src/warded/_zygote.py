"""The sandbox zygote: forks sandbox workers on request. Owner: WP-6.

Run as ``python -m warded._zygote FD RUNTIME`` by ``warded.sandbox``; ``FD`` is the
zygote's end of a Unix socket to the server and ``RUNTIME`` the server's runtime
directory, which holds the workers' spill files. The zygote imports warded once, stays
single-threaded (nothing it imports starts a thread), and for every request forks a
worker that gets a fresh socket to the server and the worker's specification. It never
runs a query itself and never reads the server's standard input or writes its standard
output (the MCP stdio transport owns both).

Unlike ``multiprocessing``'s forkserver it does not re-run the server's ``__main__``
module in each worker, so an embedding script needs no ``if __name__ == "__main__"``
guard. The kernel reaps the workers (SIGCHLD is ignored). Each worker exits when the
server closes its socket. The zygote exits when the server closes the zygote's socket,
or dies: it then stops the workers still running (by pidfd, where Linux has them) and
removes the runtime directory, so a server killed mid-query leaves no spill files
behind.
"""

from __future__ import annotations

import contextlib
import os
import select
import shutil
import signal
import socket
import struct
import sys
import time

_HEADER = struct.Struct("!Q")
_PID = struct.Struct("!q")
_STOP_WAIT_S = 2.0


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks: list[bytes] = []
    while size > 0:
        chunk = sock.recv(min(size, 1 << 20))
        if not chunk:
            return None
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def _track(children: list[int], pid: int) -> list[int]:
    """The pidfds of the workers still running, the new one ``pid`` included."""
    if not hasattr(os, "pidfd_open"):
        return children
    running: list[int] = []
    exited = set(select.select(children, [], [], 0)[0]) if children else set()
    for fd in children:
        if fd in exited:
            os.close(fd)
        else:
            running.append(fd)
    with contextlib.suppress(OSError):
        running.append(os.pidfd_open(pid))
    return running


def _stop(children: list[int]) -> None:
    """Stop the workers still running and wait (briefly) until they have exited."""
    for fd in children:
        with contextlib.suppress(OSError):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
    pending = list(children)
    deadline = time.monotonic() + _STOP_WAIT_S
    while pending and time.monotonic() < deadline:
        exited = set(select.select(pending, [], [], 0.05)[0])
        pending = [fd for fd in pending if fd not in exited]
    for fd in children:
        with contextlib.suppress(OSError):
            os.close(fd)


def main() -> None:
    control = socket.socket(fileno=int(sys.argv[1]))
    runtime = sys.argv[2] if len(sys.argv) > 2 else None
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # the kernel reaps the workers
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the server decides when to stop
    import warded.service  # noqa: F401 - preload: a worker is a fork, not a cold start
    from warded.sandbox import worker_main

    children: list[int] = []
    try:
        control.sendall(b"R")  # ready: the server waits for this before its first fork
    except OSError:
        return
    try:
        while True:
            try:
                header, fds, _, _ = socket.recv_fds(control, _HEADER.size, 1)
            except OSError:
                break
            if not header or not fds:
                break
            rest = _recv_exact(control, _HEADER.size - len(header))
            if rest is None:
                break
            (size,) = _HEADER.unpack(header + rest)
            payload = _recv_exact(control, size)
            if payload is None:
                break
            pid = os.fork()
            if pid == 0:  # the worker
                control.close()
                for fd in children:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                signal.signal(signal.SIGCHLD, signal.SIG_DFL)
                code = 0
                try:
                    worker_main(fds[0], payload)
                except BaseException:
                    code = 1
                finally:
                    os._exit(code)
            os.close(fds[0])
            children = _track(children, pid)
            try:
                control.sendall(_PID.pack(pid))
            except OSError:
                break
    finally:  # the server is gone or stopping: leave nothing running or on disk
        _stop(children)
        if runtime is not None:
            shutil.rmtree(runtime, ignore_errors=True)


if __name__ == "__main__":
    main()
