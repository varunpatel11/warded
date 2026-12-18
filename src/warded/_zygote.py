"""The sandbox zygote: forks sandbox workers on request. Owner: WP-6.

Run as ``python -m warded._zygote FD`` by ``warded.sandbox``; ``FD`` is the zygote's end
of a Unix socket to the server. The zygote imports warded once, stays single-threaded
(nothing it imports starts a thread), and for every request forks a worker that gets a
fresh socket to the server and the worker's specification. It never runs a query itself
and never reads the server's standard input or writes its standard output (the MCP
stdio transport owns both).

Unlike ``multiprocessing``'s forkserver it does not re-run the server's ``__main__``
module in each worker, so an embedding script needs no ``if __name__ == "__main__"``
guard. The kernel reaps the workers (SIGCHLD is ignored); the zygote exits when the
server closes its socket, and each worker when the server closes its own socket.
"""

from __future__ import annotations

import os
import signal
import socket
import struct
import sys

_HEADER = struct.Struct("!Q")
_PID = struct.Struct("!q")


def _recv_exact(sock: socket.socket, size: int) -> bytes | None:
    chunks: list[bytes] = []
    while size > 0:
        chunk = sock.recv(min(size, 1 << 20))
        if not chunk:
            return None
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def main() -> None:
    control = socket.socket(fileno=int(sys.argv[1]))
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)  # the kernel reaps the workers
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # the server decides when to stop
    import warded.service  # noqa: F401 - preload: a worker is a fork, not a cold start
    from warded.sandbox import worker_main

    try:
        control.sendall(b"R")  # ready: the server waits for this before its first fork
    except OSError:
        return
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
            signal.signal(signal.SIGCHLD, signal.SIG_DFL)
            code = 0
            try:
                worker_main(fds[0], payload)
            except BaseException:
                code = 1
            finally:
                os._exit(code)
        os.close(fds[0])
        try:
            control.sendall(_PID.pack(pid))
        except OSError:
            break


if __name__ == "__main__":
    main()
