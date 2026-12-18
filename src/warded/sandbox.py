"""Containment: query tools run in sandbox worker processes. Owner: WP-6.

Everything that handles a caller's query runs in a worker process, never in the server
process: SQLGlot parsing, the guard's size analysis and regeneration round trip,
binding, govern, planning, rendering, every backend statement (DuckDB and SQLite sources
and the federation engine) and shaping. The server process authenticates, admits, keeps
the audit log and serves metadata tools; it hands ``query_sql``, ``query_semantic`` and
``explain_query`` to a worker and waits for the answer.

The static checks (the guard's size bounds, the function allow-list) are defence in
depth. This module is the guarantee that a query which gets past them cannot take the
server down:

- **Memory.** While a worker runs a call, the server reads the worker's resident memory
  every ``_POLL_S`` and kills it once it exceeds ``limits.max_memory_mb``: the call ends
  with RESULT_TOO_LARGE (``details.limit = "max_memory_mb"``). Each DuckDB database a
  worker opens is limited to half of ``max_memory_mb``, so DuckDB's own operators stop
  cleanly first. Workers ask the kernel to pick them first under memory pressure
  (``oom_score_adj``). Resident memory, not ``RLIMIT_AS``: DuckDB reserves about 8 GB of
  address space per database it opens, so any address-space limit low enough to matter
  stops DuckDB from opening a database at all (docs/DECISIONS.md section 6).
- **Time.** The server kills a worker that has not answered ``_GRACE_S`` after the
  call's deadline (``request_timeout_s``, or the role's lower limit): the call ends with
  TIMEOUT, whatever stage it was in (a guard analysis, a plan, a statement).
- **Crashes.** A worker that dies while running a call ends that call only, with
  INTERNAL_ERROR (logged). The next call gets a new worker, and an idle worker that died
  (the kernel's OOM killer picks workers first) is replaced before it is given a call.
  Every outcome is audited by the server.
- **Disk.** DuckDB spills data out of memory only in workers, each into a private
  directory of its own under the process's runtime directory (``warded-*`` in the
  system temporary directory, mode 0700), at most ``limits.max_spill_mb`` per DuckDB
  database; never beside a source database or in the working directory. While the
  server runs, it removes a worker's directory once the worker has exited, however the
  worker stopped. The runtime directory is removed when the last sandbox closes, or by
  the zygote when the server dies (after it has stopped the workers still running). When
  the zygote is killed with the server (a container stop, a cgroup out-of-memory kill),
  nothing is left running to clean up: the next process to open a sandbox as the same
  user removes the directory, which it knows is abandoned because nobody holds its owner
  lock (``OWNER_LOCK``, ``sweep_runtimes``; security review 5, F-a).

Workers are forked by a zygote (``warded._zygote``): one helper process per server,
started with the first sandbox (which waits until it has imported warded, so no call
pays for that) and stopped when the last one closes, that forks a worker on request.
A new worker therefore costs a fork and building the components from the server's
configuration (the server's source snapshots are reused: workers never introspect). A
worker serves one call at a time and is reused until it is killed, its call ran out of
memory, it holds more than a quarter of ``max_memory_mb`` (at least 128 MiB) after a
call, or it has served 1,000 calls. Idle workers therefore hold at most
``max_concurrent_queries`` x that (about 100 MiB each on the demo). Messages from a
worker are JSON, never pickles: the server does not deserialise code from a process
that ran untrusted SQL. Each reply also carries the worker's ``warded`` log records,
which the server logs through its own handlers and levels (so ``warded --debug`` works
as without a sandbox), and a reply larger than ``_MAX_REPLY_BYTES`` (256 MiB) becomes
RESULT_TOO_LARGE in the worker, so the server never holds more than that for one call.
The sandbox needs ``fork`` and Unix sockets (Linux, macOS); memory is measured where
``/proc`` exists (Linux), elsewhere only the deadline applies (``memory_enforced`` is
false).
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import os
import pickle
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any, ClassVar, Final

from pydantic import JsonValue

from warded.config.loader import LoadedConfig
from warded.context import CallContext
from warded.errors import ErrorCode, Position, WardedError
from warded.ir import SourceSnapshot

__all__ = [
    "OWNER_LOCK",
    "Outcome",
    "Sandbox",
    "SandboxSpec",
    "error_to_json",
    "exited",
    "keep_zygote",
    "memory_enforced",
    "memory_error",
    "start_time",
    "supported",
    "sweep_runtimes",
    "worker_main",
]

logger = logging.getLogger("warded")

_POLL_S: Final = 0.01
"""How often the server checks a busy worker's memory."""

_GRACE_S: Final = 0.5
"""How long after the call's deadline a worker may take to report its own TIMEOUT."""

_START_TIMEOUT_S: Final = 60.0
_STOP_WAIT_S: Final = 5.0
_EXIT_WAIT_S: Final = 10.0
"""How long the server waits for a stopped worker to exit before removing its files."""
_MAX_REPLY_BYTES: Final = 256 * 1024 * 1024
_RETIRE_FRACTION: Final = 0.25
_RETIRE_FLOOR: Final = 128 * 1024 * 1024
"""An idle worker holds at most a quarter of ``max_memory_mb``, and at least this may
always stay (a worker that has run DuckDB queries holds about 100 MiB)."""
_MAX_CALLS: Final = 1_000
"""Calls a worker serves before it is replaced (slow growth: caches, fragmentation)."""
_PAGE_SIZE: Final = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
_HEADER: Final = struct.Struct("!Q")
_PID: Final = struct.Struct("!q")


def supported() -> bool:
    """True when this platform can run sandbox workers (``fork`` and fd passing)."""
    return hasattr(os, "fork") and hasattr(socket, "send_fds") and hasattr(socket, "AF_UNIX")


def memory_enforced() -> bool:
    """True when worker memory can be measured on this platform (``/proc``)."""
    return os.path.exists(f"/proc/{os.getpid()}/stat")


def _proc_stat(pid: int) -> tuple[int, int] | None:
    """``(start time, resident bytes)`` of a process from ``/proc/<pid>/stat``, or None.
    The start time tells a worker from a later process that reused its pid."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            text = fh.read()
        fields = text[text.rindex(")") + 2 :].split()
        return int(fields[19]), int(fields[21]) * _PAGE_SIZE  # stat fields 22 and 24
    except (OSError, ValueError, IndexError):
        return None


def start_time(pid: int) -> int | None:
    """The ``/proc`` start time of process ``pid`` (None without ``/proc``): with the pid,
    it names one process, never a later one that reused the pid."""
    stat = _proc_stat(pid)
    return stat[0] if stat is not None else None


def exited(pid: int, started: int | None) -> bool:
    """True when process ``pid`` (started at ``started``, its ``/proc`` start time) has
    exited: no longer listed, a zombie, or the pid now belongs to another process. Where
    there is no ``/proc``, there is no telling, and the answer is True."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            text = fh.read()
        fields = text[text.rindex(")") + 2 :].split()
        if started is not None and int(fields[19]) != started:
            return True
        return fields[0] in ("Z", "X")  # state: zombie or dead
    except (OSError, ValueError, IndexError):
        return True


# =========================================================================== runtime directory

OWNER_LOCK: Final = "owner.lock"
"""The runtime directory's owner lock: a file the server process that made the
directory holds an exclusive ``flock`` on for as long as the directory is in use. The
kernel releases the lock however the process ends, so a lock that can be taken means
the owner is gone, without reading pids that may have been reused, in this or another
pid namespace. The file also names the owner's pid and start time, for people."""

_RUNTIME_PREFIX: Final = "warded-"


def _claim(runtime: Path) -> int:
    """Take the owner lock of a new runtime directory and return its descriptor. The
    file is made and locked under another name, then renamed, so a sweep never sees it
    unlocked."""
    import fcntl

    staged = runtime / (OWNER_LOCK + ".new")
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(staged, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(fd, f"pid {os.getpid()} start_time {start_time(os.getpid())}\n".encode())
        os.rename(staged, runtime / OWNER_LOCK)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _remove_runtime(runtime: Path | None, owner: int | None) -> None:
    """Remove a runtime directory, then let go of its owner lock."""
    if runtime is not None:
        shutil.rmtree(runtime, ignore_errors=True)
    if owner is not None:
        with contextlib.suppress(OSError):
            os.close(owner)


def sweep_runtimes(root: Path | None = None) -> list[Path]:
    """Remove the runtime directories in ``root`` (default: the system temporary
    directory) that their owners abandoned, and return them. A server killed together
    with its zygote (a container stop, a cgroup out-of-memory kill) leaves its runtime
    directory behind, with any spill files its workers wrote. Only a directory that is
    named ``warded-*``, is not a symbolic link, belongs to this user and holds an owner
    lock that nobody holds is removed; one still being made has no lock file yet, and
    other ``warded-*`` directories have none at all."""
    import fcntl

    base = Path(tempfile.gettempdir()) if root is None else root
    removed: list[Path] = []
    try:
        entries = list(os.scandir(base))
    except OSError:
        return removed
    uid = os.getuid()
    for entry in entries:
        if not entry.name.startswith(_RUNTIME_PREFIX):
            continue
        try:
            info = entry.stat(follow_symlinks=False)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
            continue
        path = Path(entry.path)
        try:
            fd = os.open(path / OWNER_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:  # no owner lock: not a runtime directory, or one being made
            continue
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:  # held: its owner is running
                continue
            shutil.rmtree(path, ignore_errors=True)
            removed.append(path)
        finally:
            os.close(fd)
    if removed:
        logger.warning(
            "removed %d runtime directories left by sandboxes that were killed", len(removed)
        )
    return removed


# =========================================================================== spec


@dataclass(frozen=True)
class SandboxSpec:
    """What a worker needs to build the same components as the server: the loaded
    configuration, the server's source snapshots (None: unavailable) and the cursor
    signing key, so cursors from any worker or the server verify everywhere."""

    config: LoadedConfig
    snapshots: Mapping[str, SourceSnapshot | None]
    cursor_key: bytes
    spill_dir: str | None = None
    """The worker's private directory for DuckDB spill files (set for each worker)."""

    @property
    def max_memory_mb(self) -> int:
        return self.config.project.limits.max_memory_mb


@dataclass
class Outcome:
    """A worker's answer: the tool's response as JSON, or the error it ended with, and
    the audit facts it gathered."""

    result: dict[str, Any] | None
    error: WardedError | None
    draft: dict[str, Any] = field(default_factory=dict)


# =========================================================================== server side


class _WorkerLostError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # "timeout", "memory", "died"


class _DeadlineError(Exception):
    """The call's deadline passed while it waited for the zygote."""


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    while size > 0:
        chunk = sock.recv(min(size, 1 << 20))
        if not chunk:
            raise OSError("the sandbox zygote closed its socket")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


class _Zygote:
    """The server's helper process that forks workers (``warded._zygote``). One per
    server process, shared by every open sandbox (``attach``/``detach`` count them),
    restarted if it dies, and stopped when the last sandbox closes.

    It comes with the process's runtime directory (``warded-*`` under the system
    temporary directory, mode 0700), which holds one private spill directory per worker
    and the owner lock (``OWNER_LOCK``) this process holds while the directory is in
    use. The directory is removed when the last sandbox closes, by the zygote itself when
    the server dies (it then stops the workers still running first), and otherwise by the
    sweep (``sweep_runtimes``) the next process to make one runs first."""

    _shared: ClassVar[_Zygote | None] = None
    _runtime: ClassVar[Path | None] = None
    _owner: ClassVar[int | None] = None  # the descriptor holding the owner lock
    _users: ClassVar[int] = 0
    _shared_lock: ClassVar[threading.Lock] = threading.Lock()

    @classmethod
    def attach(cls) -> None:
        """One more open sandbox: start the zygote unless one is running."""
        with cls._shared_lock:
            cls._users += 1
            try:
                if cls._runtime is None:
                    sweep_runtimes()  # what sandboxes that were killed left behind
                    made = Path(tempfile.mkdtemp(prefix=_RUNTIME_PREFIX))
                    try:
                        cls._owner = _claim(made)
                    except BaseException:
                        shutil.rmtree(made, ignore_errors=True)
                        raise
                    cls._runtime = made
                cls._running()
            except BaseException:
                cls._users -= 1
                if cls._users == 0:
                    runtime, cls._runtime = cls._runtime, None
                    owner, cls._owner = cls._owner, None
                    _remove_runtime(runtime, owner)
                raise

    @classmethod
    def detach(cls) -> None:
        """One open sandbox fewer: stop the zygote and remove the runtime directory when
        none is left."""
        with cls._shared_lock:
            if cls._users == 0:
                return
            cls._users -= 1
            if cls._users:
                return
            zygote, cls._shared = cls._shared, None
            runtime, cls._runtime = cls._runtime, None
            owner, cls._owner = cls._owner, None
        if zygote is not None:
            zygote.stop()
        _remove_runtime(runtime, owner)

    @classmethod
    def shared(cls) -> _Zygote:
        """The running zygote (restarted if it died) while a sandbox is open."""
        with cls._shared_lock:
            if cls._users == 0:
                raise OSError("no sandbox is open")
            return cls._running()

    @classmethod
    def _running(cls) -> _Zygote:
        """Under ``_shared_lock``: the zygote, started (or restarted) when needed."""
        zygote = cls._shared
        if zygote is None or zygote.process.poll() is not None:
            if zygote is not None:
                zygote.stop()  # it died: release its socket
            if cls._runtime is None:  # pragma: no cover - attach creates it first
                raise OSError("no runtime directory")
            zygote = cls._shared = cls(cls._runtime)
        return zygote

    def __init__(self, runtime: Path) -> None:
        self.runtime = runtime
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.process = subprocess.Popen(  # noqa: S603 - this interpreter, our own module
            [sys.executable, "-m", "warded._zygote", str(theirs.fileno()), str(runtime)],
            pass_fds=[theirs.fileno()],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,  # MCP stdio owns the server's standard output
            close_fds=True,
        )
        theirs.close()
        ours.settimeout(_START_TIMEOUT_S)
        self._sock = ours
        self._lock = threading.Lock()
        try:  # wait until it has imported warded, so no call pays for that
            _recv_exact(ours, 1)
        except OSError:
            self.process.kill()
            ours.close()
            raise

    def fork(self, payload: bytes, *, deadline: float) -> tuple[int, socket.socket]:
        """A new worker: its pid and the server's end of its socket. Waiting for another
        fork to finish, and the exchange itself, end at ``deadline`` (the call's, plus the
        grace): a zygote that does not answer by then is stopped and restarted later."""
        if not self._lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise _DeadlineError
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self._sock.settimeout(min(_START_TIMEOUT_S, max(0.001, deadline - time.monotonic())))
            socket.send_fds(self._sock, [_HEADER.pack(len(payload))], [theirs.fileno()])
            self._sock.sendall(payload)
            (pid,) = _PID.unpack(_recv_exact(self._sock, _PID.size))
        except OSError:
            ours.close()
            with contextlib.suppress(OSError):
                self.process.kill()
            raise
        finally:
            self._lock.release()
            theirs.close()
        return pid, ours

    def stop(self) -> None:
        """Close the control socket, which ends the zygote, and wait for it to exit."""
        with self._lock, contextlib.suppress(OSError):  # never in the middle of a fork
            self._sock.close()
        try:
            self.process.wait(timeout=_STOP_WAIT_S)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(OSError):
                self.process.kill()
            self.process.wait()


@contextlib.contextmanager
def keep_zygote() -> Iterator[None]:
    """Keep the zygote running while this is held, so that services opened and closed
    one after another (a test suite, a notebook) do not each start a new one. Without
    it, the zygote stops when the last open sandbox closes."""
    _Zygote.attach()
    try:
        yield
    finally:
        _Zygote.detach()


class _Worker:
    """One worker process and the server's end of its socket. The worker is a child of
    the zygote, so it is identified by its pid and its start time (or a pidfd), never by
    the pid alone: the server never signals a process that merely reused the pid."""

    def __init__(self, spec: SandboxSpec, *, deadline: float, rss_limit: int | None) -> None:
        """Start a worker for a call whose deadline is ``deadline``: starting counts against
        it (plus the grace), and the memory watchdog runs from the start (security review
        4, F5). Past the deadline the call ends with TIMEOUT; a worker that cannot start,
        or outgrows ``rss_limit`` while it builds its components, with INTERNAL_ERROR."""
        start_by = min(time.monotonic() + _START_TIMEOUT_S, deadline + _GRACE_S)
        self.calls = 0
        self.spill: Path | None = None  # removed once the worker has exited (``kill``)
        try:
            zygote = _Zygote.shared()
            if spec.config.project.limits.max_spill_mb > 0:
                self.spill = Path(tempfile.mkdtemp(prefix="worker-", dir=zygote.runtime))
                spec = dataclasses.replace(spec, spill_dir=str(self.spill))
            self.pid, sock = zygote.fork(pickle.dumps(spec), deadline=start_by)
        except (OSError, _DeadlineError) as exc:
            if self.spill is not None:
                shutil.rmtree(self.spill, ignore_errors=True)
            raise _start_error(type(exc).__name__, start_by) from None
        self.conn = Connection(sock.detach())
        self._started = start_time(self.pid)
        self._pidfd: int | None = None
        if hasattr(os, "pidfd_open"):
            with contextlib.suppress(OSError):
                self._pidfd = os.pidfd_open(self.pid)
        self._gone = False
        try:
            ready = self._receive(start_by, rss_limit=rss_limit)
        except _WorkerLostError as lost:
            self.kill(wait=True)
            raise _start_error(lost.reason, start_by) from None
        message = json.loads(ready)
        if not message.get("ready"):
            self.kill(wait=True)
            raise WardedError(
                ErrorCode.INTERNAL_ERROR, f"sandbox worker failed: {message.get('error')}"
            )

    def _receive(self, deadline: float, rss_limit: int | None) -> bytes:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _WorkerLostError("timeout")
            try:
                if self.conn.poll(min(remaining, _POLL_S)):
                    return self.conn.recv_bytes(_MAX_REPLY_BYTES)
            except (EOFError, OSError):
                self._gone = True
                raise _WorkerLostError("died") from None
            if rss_limit is not None:
                rss = self.rss()
                if rss is not None and rss > rss_limit:
                    raise _WorkerLostError("memory")

    def call(self, payload: bytes, *, deadline: float, rss_limit: int | None) -> bytes:
        self.calls += 1
        try:
            self.conn.send_bytes(payload)
        except (OSError, ValueError):
            self._gone = True
            raise _WorkerLostError("died") from None
        return self._receive(deadline, rss_limit)

    def alive(self) -> bool:
        """False once the worker has exited (stopped by the server, or by anything else:
        the kernel's OOM killer picks workers first). Without a pidfd or ``/proc`` there
        is no telling, and the worker counts as alive."""
        if self._gone:
            return False
        try:
            if self.conn.poll(0):  # an idle worker has nothing to say: its end is closed
                return False
        except (OSError, EOFError, ValueError):
            return False
        if self._pidfd is not None:
            try:
                return not select.select([self._pidfd], [], [], 0)[0]
            except (OSError, ValueError):
                return False
        if not memory_enforced():
            return True
        return not exited(self.pid, self._started)

    def rss(self) -> int | None:
        """The worker's resident memory, or None when it cannot be read or the pid now
        belongs to another process."""
        stat = _proc_stat(self.pid)
        if stat is None or (self._started is not None and stat[0] != self._started):
            return None
        return stat[1]

    def kill(self, *, wait: bool = False) -> threading.Thread | None:
        """Stop the worker (SIGKILL) and remove its spill directory once it has exited:
        before returning when ``wait`` is set, else in the background thread returned."""
        if not self._gone:
            self._gone = True
            with contextlib.suppress(OSError):
                if self._pidfd is not None:
                    signal.pidfd_send_signal(self._pidfd, signal.SIGKILL)
                else:
                    stat = _proc_stat(self.pid)
                    if self._started is None or (stat is not None and stat[0] == self._started):
                        os.kill(self.pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            self.conn.close()
        pidfd, self._pidfd = self._pidfd, None
        spill, self.spill = self.spill, None
        if spill is None:
            if pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(pidfd)
            return None
        if wait:
            _remove_when_gone(self.pid, self._started, pidfd, spill)
            return None
        cleanup = threading.Thread(
            target=_remove_when_gone,
            args=(self.pid, self._started, pidfd, spill),
            name="warded-spill-cleanup",
            daemon=True,
        )
        cleanup.start()
        return cleanup


def _start_error(reason: str, start_by: float) -> WardedError:
    """Why a worker did not start, as the call's error: TIMEOUT once the call's time is
    up, else INTERNAL_ERROR (logged)."""
    if time.monotonic() >= start_by:
        logger.warning("sandbox worker did not start before the deadline (%s)", reason)
        return WardedError(
            ErrorCode.TIMEOUT,
            "The query ran past its time limit while a sandbox worker started.",
            details={"stage": "sandbox"},
        )
    if reason == "memory":
        logger.error("sandbox worker exceeded max_memory_mb while it started")
    else:
        logger.error("sandbox worker did not start (%s)", reason)
    return WardedError(ErrorCode.INTERNAL_ERROR, f"sandbox worker did not start ({reason})")


def _remove_when_gone(pid: int, started: int | None, pidfd: int | None, path: Path) -> None:
    """Wait (at most ``_EXIT_WAIT_S``) until a stopped worker has exited, then remove its
    spill directory: a process that has exited writes nothing more. The pidfd (or the
    start time in ``/proc``) tells the worker from a later process with its pid."""
    deadline = time.monotonic() + _EXIT_WAIT_S
    try:
        while time.monotonic() < deadline:
            if pidfd is not None:
                try:
                    if select.select([pidfd], [], [], 0.05)[0]:
                        break
                except (OSError, ValueError):
                    break
            else:
                if exited(pid, started):
                    break
                time.sleep(0.01)
    finally:
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)
    shutil.rmtree(path, ignore_errors=True)


class Sandbox:
    """A pool of worker processes for the query tools of one ``Warded`` service.

    ``run`` takes an idle worker (starting one when none is idle; the service's
    admission bounds how many run at once), sends the call and watches the worker's
    memory and the call's deadline until it answers. Thread-safe."""

    def __init__(self, spec: SandboxSpec) -> None:
        if not supported():
            raise WardedError(
                ErrorCode.CONFIG_INVALID,
                "limits.sandbox needs fork and Unix sockets, which this platform lacks.",
                hint="Run warded on Linux or macOS, or set limits.sandbox: false and"
                " contain the server another way.",
            )
        self._spec = spec
        self._idle: list[_Worker] = []
        self._busy: set[_Worker] = set()
        self._cleanups: list[threading.Thread] = []  # spill directories being removed
        self._lock = threading.Lock()
        self._closed = False
        limit = spec.max_memory_mb * 1024 * 1024
        self._rss_limit = limit if memory_enforced() else None
        self._idle_limit = max(_RETIRE_FLOOR, int(limit * _RETIRE_FRACTION))
        if self._rss_limit is None:
            logger.warning(
                "worker memory cannot be measured on this platform: limits.max_memory_mb is"
                " not enforced; request_timeout_s still is"
            )
        try:
            _Zygote.attach()  # one zygote per server process, shared by every sandbox
        except OSError as exc:
            raise WardedError(
                ErrorCode.INTERNAL_ERROR, f"the sandbox could not start ({exc})"
            ) from None

    @property
    def max_memory_mb(self) -> int:
        return self._spec.max_memory_mb

    @property
    def idle_limit(self) -> int:
        """Most resident bytes a worker may hold to be kept for the next call: a quarter
        of ``max_memory_mb``, at least 128 MiB (security review 4, F4)."""
        return self._idle_limit

    def _take(self, worker: _Worker | None) -> _Worker | None:
        """Mark ``worker`` busy, or pop an idle one when it is None."""
        with self._lock:
            if not self._closed:
                if worker is None and self._idle:
                    worker = self._idle.pop()
                if worker is not None:
                    self._busy.add(worker)
                return worker
        if worker is not None:
            worker.kill(wait=True)
        raise WardedError(ErrorCode.SOURCE_UNAVAILABLE, "The service is shutting down.")

    def _retire(self, worker: _Worker) -> None:
        """Stop a worker that is no longer busy; ``close`` waits for its files to go."""
        cleanup = worker.kill()
        with self._lock:
            self._busy.discard(worker)
            if cleanup is not None:
                self._cleanups = [t for t in self._cleanups if t.is_alive()]
                self._cleanups.append(cleanup)

    def _acquire(self, deadline: float) -> _Worker:
        """An idle worker that is still alive (a dead one is cleared away: the kernel's
        OOM killer picks workers first), else a new one started within ``deadline``."""
        while (idle := self._take(None)) is not None:
            if idle.alive():
                return idle
            self._retire(idle)  # gone already: close its socket, remove its spill files
        worker = self._take(_Worker(self._spec, deadline=deadline, rss_limit=self._rss_limit))
        if worker is None:  # pragma: no cover - _take returns the worker it is given
            raise WardedError(ErrorCode.INTERNAL_ERROR, "no sandbox worker")
        return worker

    def _release(self, worker: _Worker, *, keep: bool) -> None:
        """Keep a worker for the next call, or retire it: after ``_MAX_CALLS`` calls, or
        when a call left it holding more than ``idle_limit``."""
        if keep and worker.calls >= _MAX_CALLS:
            keep = False
        if keep and self._rss_limit is not None:
            rss = worker.rss()
            keep = rss is not None and rss <= self._idle_limit
        with self._lock:
            if keep and not self._closed:
                self._busy.discard(worker)
                self._idle.append(worker)
                return
        self._retire(worker)

    def run(self, tool: str, request: Mapping[str, JsonValue], ctx: CallContext) -> Outcome:
        """Run one query tool call in a worker. The worker's own errors come back in the
        ``Outcome``; a worker that runs out of memory or time, or dies, is killed and the
        call ends with RESULT_TOO_LARGE, TIMEOUT or INTERNAL_ERROR."""
        worker = self._acquire(ctx.deadline)
        try:
            payload = _call_payload(tool, request, ctx)  # after the worker start, if any
            reply = worker.call(
                payload, deadline=ctx.deadline + _GRACE_S, rss_limit=self._rss_limit
            )
        except _WorkerLostError as lost:
            self._retire(worker)
            raise self._lost_error(lost.reason, ctx) from None
        except BaseException:
            self._release(worker, keep=False)
            raise
        try:
            message = json.loads(reply)
            outcome = Outcome(
                result=message.get("result"),
                error=_error_from_json(message["error"]) if message.get("error") else None,
                draft=message.get("draft") or {},
            )
            _replay_logs(message.get("logs") or [])
        except (ValueError, KeyError, TypeError):
            self._release(worker, keep=False)
            raise WardedError(ErrorCode.INTERNAL_ERROR, "unreadable sandbox reply") from None
        self._release(worker, keep=not message.get("recycle"))
        return outcome

    def _lost_error(self, reason: str, ctx: CallContext) -> WardedError:
        limit = self._spec.max_memory_mb
        if reason == "timeout":
            logger.warning("sandbox worker stopped at the deadline (query_id=%s)", ctx.query_id)
            return WardedError(
                ErrorCode.TIMEOUT,
                "The query ran past its time limit and was stopped.",
                details={"stage": "sandbox"},
            )
        if reason == "memory":
            logger.warning(
                "sandbox worker stopped above max_memory_mb=%d (query_id=%s)", limit, ctx.query_id
            )
            return memory_error(limit)
        logger.error("sandbox worker died (query_id=%s)", ctx.query_id)
        return WardedError(ErrorCode.INTERNAL_ERROR, "sandbox worker died")

    def close(self) -> None:
        """Stop every worker, and the zygote when this was the last open sandbox."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            workers = [*self._idle, *self._busy]
            self._idle.clear()
            self._busy.clear()
            cleanups, self._cleanups = self._cleanups, []
        for worker in workers:
            worker.kill(wait=True)
        for cleanup in cleanups:  # workers retired earlier
            cleanup.join(_EXIT_WAIT_S)
        _Zygote.detach()  # every spill directory of this sandbox is gone by now


def _call_payload(tool: str, request: Mapping[str, JsonValue], ctx: CallContext) -> bytes:
    """One call for a worker, as JSON: the tool, its request and the call context."""
    principal = ctx.principal
    return json.dumps(
        {
            "tool": tool,
            "request": request,
            "query_id": ctx.query_id,
            "principal": {
                "subject": principal.subject,
                "roles": list(principal.roles),
                "display_name": principal.display_name,
                "groups": list(principal.groups),
                "attributes": {
                    k: (v if isinstance(v, str) else list(v))
                    for k, v in principal.attributes.items()
                },
                "auth_method": principal.auth_method.value,
            },
            "role": ctx.role,
            "surface": ctx.surface.value,
            "remaining_s": ctx.remaining_s(),
        }
    ).encode("utf-8")


# =========================================================================== errors as JSON


def memory_error(limit_mb: int) -> WardedError:
    """RESULT_TOO_LARGE for a call stopped at ``max_memory_mb``."""
    return WardedError(
        ErrorCode.RESULT_TOO_LARGE,
        f"The query needed more than max_memory_mb ({limit_mb} MB) and was stopped.",
        hint="Filter or aggregate earlier, and avoid building large values.",
        details={"limit": "max_memory_mb", "max_memory_mb": limit_mb},
    )


def error_to_json(error: WardedError) -> dict[str, JsonValue]:
    return {
        "code": error.code.value,
        "message": error.message,
        "hint": error.hint,
        "candidates": list(error.candidates),
        "position": error.position.model_dump() if error.position is not None else None,
        "retry_after_s": error.retry_after_s,
        "details": dict(error.details),
    }


def _error_from_json(data: Mapping[str, Any]) -> WardedError:
    position = data.get("position")
    return WardedError(
        ErrorCode(data["code"]),
        str(data.get("message") or ""),
        hint=data.get("hint"),
        candidates=[str(c) for c in data.get("candidates") or []],
        position=Position.model_validate(position) if position else None,
        retry_after_s=data.get("retry_after_s"),
        details=data.get("details") or {},
    )


# =========================================================================== logs


_MAX_LOG_RECORDS: Final = 200
_MAX_LOG_CHARS: Final = 4_000


class _LogBuffer(logging.Handler):
    """Collects a worker's ``warded`` log records at every level; each reply carries them
    to the server, which logs them through its own configuration (levels, handlers,
    ``warded --debug``). Backend text stays at DEBUG level, exactly as in the server."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.setFormatter(logging.Formatter("%(message)s"))
        self.records: list[list[JsonValue]] = []

    def emit(self, record: logging.LogRecord) -> None:
        if len(self.records) < _MAX_LOG_RECORDS:
            text = self.format(record)[:_MAX_LOG_CHARS]
            self.records.append([record.name, record.levelno, text])

    def drain(self) -> list[list[JsonValue]]:
        records, self.records = self.records, []
        return records


def _replay_logs(records: list[Any]) -> None:
    for name, level, text in records[:_MAX_LOG_RECORDS]:
        if isinstance(name, str) and name.startswith("warded") and isinstance(level, int):
            logging.getLogger(name).log(level, "%s", str(text)[:_MAX_LOG_CHARS])


# =========================================================================== worker side


def _harden_worker() -> None:
    """Best effort: be the kernel's first choice when memory runs out."""
    with contextlib.suppress(OSError), open("/proc/self/oom_score_adj", "w") as fh:
        fh.write("1000")


def worker_main(fd: int, payload: bytes) -> None:
    """A worker's life (called in the process the zygote forked): build the components
    from ``payload`` (the server's pickled ``SandboxSpec``: the server is the only writer
    of the zygote's socket), report ready, then answer one call at a time until the
    server closes the socket ``fd``."""
    conn = Connection(fd)
    spec = pickle.loads(payload)  # noqa: S301 - written by the server that started us
    _harden_worker()
    logs = _LogBuffer()
    log = logging.getLogger("warded")
    log.handlers = [logs]
    log.setLevel(logging.DEBUG)
    log.propagate = False
    try:
        from warded.service import sandbox_worker_app, serve_contained

        app = sandbox_worker_app(spec)
    except BaseException as exc:  # report and stop: the server fails the call
        conn.send_bytes(json.dumps({"ready": False, "error": type(exc).__name__}).encode())
        return
    conn.send_bytes(b'{"ready": true}')
    while True:
        try:
            data = conn.recv_bytes()
        except (EOFError, OSError):
            break
        reply: dict[str, JsonValue]
        try:
            reply = serve_contained(app, data)
        except MemoryError:
            reply = {"error": error_to_json(memory_error(spec.max_memory_mb)), "recycle": True}
        reply["logs"] = logs.drain()  # type: ignore[assignment]
        try:
            conn.send_bytes(_encoded(reply))
        except (OSError, ValueError, MemoryError):
            break
    app.close()


def _encoded(reply: dict[str, JsonValue]) -> bytes:
    """A reply as JSON; one larger than the server accepts becomes RESULT_TOO_LARGE, so
    the server never holds more than ``_MAX_REPLY_BYTES`` of one call's page."""
    data = json.dumps(reply).encode("utf-8")
    if len(data) <= _MAX_REPLY_BYTES:
        return data
    too_large = WardedError(
        ErrorCode.RESULT_TOO_LARGE,
        "The page is too large to return; ask for fewer rows or narrower columns.",
        hint="Lower page_size, select fewer columns, or aggregate.",
        details={"limit": "reply_bytes", "max_reply_bytes": _MAX_REPLY_BYTES},
    )
    smaller = {"error": error_to_json(too_large), "draft": reply.get("draft"), "logs": []}
    return json.dumps(smaller).encode("utf-8")
