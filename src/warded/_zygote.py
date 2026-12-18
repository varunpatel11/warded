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
or dies: it then stops the workers still running (by pidfd where Python has them, else
by pid while ``/proc`` shows the pid still names the worker) and removes the runtime
directory, so a server killed mid-query leaves no spill files behind. When the zygote
is killed too, the next sandbox to start removes the directory instead
(``warded.sandbox.sweep_runtimes``).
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


Child = tuple[int, int | None, int | None]
"""A worker: its pid, its ``/proc`` start time and its pidfd (None where unavailable)."""


def _gone(child: Child) -> bool:
    from warded.sandbox import exited

    pid, started, pidfd = child
    if pidfd is not None:
        try:
            return bool(select.select([pidfd], [], [], 0)[0])
        except (OSError, ValueError):
            return True
    return exited(pid, started)


def _close(child: Child) -> None:
    if child[2] is not None:
        with contextlib.suppress(OSError):
            os.close(child[2])


def _track(children: list[Child], pid: int) -> list[Child]:
    """The workers still running, the new one ``pid`` included."""
    from warded.sandbox import start_time

    running: list[Child] = []
    for child in children:
        if _gone(child):
            _close(child)
        else:
            running.append(child)
    pidfd: int | None = None
    if hasattr(os, "pidfd_open"):
        with contextlib.suppress(OSError):
            pidfd = os.pidfd_open(pid)
    running.append((pid, start_time(pid), pidfd))
    return running


def _stop(children: list[Child]) -> None:
    """Stop the workers still running and wait (briefly) until they have exited. Without
    a pidfd a worker is signalled only while its pid still names it (start time)."""
    for child in children:
        pid, started, pidfd = child
        with contextlib.suppress(OSError):
            if pidfd is not None:
                signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            elif started is not None and not _gone(child):
                os.kill(pid, signal.SIGKILL)
    pending = list(children)
    deadline = time.monotonic() + _STOP_WAIT_S
    while pending and time.monotonic() < deadline:
        pending = [child for child in pending if not _gone(child)]
        if pending:
            time.sleep(0.02)
    for child in children:
        _close(child)


def main() -> None:
    control = socket.socket(fileno=int(sys.argv[1]))
    runtime = sys.argv[2] if len(sys.argv) > 2 else None
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # the kernel reaps the workers
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the server decides when to stop
    import warded.service  # noqa: F401 - preload: a worker is a fork, not a cold start
    from warded.sandbox import worker_main

    children: list[Child] = []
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
                for child in children:
                    _close(child)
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
