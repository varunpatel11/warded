"""Audit sinks and SQL redaction helpers. Owner: WP-6.

``JsonlSink`` appends one line per event (``AuditEvent.model_dump_json()``) under a lock,
creating the file with mode 0600 and its directory if needed; rotation is left to the
operator (logrotate ``copytruncate``). ``MemorySink`` keeps events for tests.
"""

from __future__ import annotations

import hashlib
import os
import sys
import threading
from pathlib import Path
from typing import TextIO

from sqlglot import exp

from warded.audit.events import AuditEvent
from warded.config.models import AuditConfig
from warded.interfaces import AuditSink

__all__ = [
    "JsonlSink",
    "MemorySink",
    "NullSink",
    "StdoutSink",
    "build_sink",
    "redact_literals",
    "sql_fingerprint",
]

_LITERAL_TYPES: tuple[type[exp.Expr], ...] = (
    exp.Literal,
    exp.HexString,
    exp.ByteString,
    exp.BitString,
    exp.National,
    exp.RawString,
)


class JsonlSink:
    """One JSON line per event. Thread-safe; the file is created with mode 0600."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._fh: TextIO | None = os.fdopen(fd, "a", encoding="utf-8")

    def emit(self, event: AuditEvent) -> None:
        line = event.model_dump_json() + "\n"
        with self._lock:
            if self._fh is None:
                raise RuntimeError("audit sink is closed")
            self._fh.write(line)
            self._fh.flush()

    def close(self) -> None:
        with self._lock:
            if self._fh is not None:
                self._fh.close()
                self._fh = None


class StdoutSink:
    """One JSON line per event on standard output (containers, log shippers). Never use
    it with the MCP stdio transport, which owns standard output."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    def emit(self, event: AuditEvent) -> None:
        line = event.model_dump_json() + "\n"
        with self._lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def close(self) -> None:
        return None


class NullSink:
    def emit(self, event: AuditEvent) -> None:
        return None

    def close(self) -> None:
        return None


class MemorySink:
    """Keeps events in memory, for tests and evals."""

    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def emit(self, event: AuditEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        return None


def build_sink(config: AuditConfig, *, project_dir: Path) -> AuditSink:
    if config.sink == "jsonl":
        path = Path(config.path).expanduser()
        return JsonlSink(path if path.is_absolute() else project_dir / path)
    if config.sink == "stdout":
        return StdoutSink()
    return NullSink()


def redact_literals(ast: exp.Expr, *, dialect: str) -> str:
    """SQL with every string and number literal replaced by ``?``."""
    tree = ast.copy()
    for node in list(tree.find_all(*_LITERAL_TYPES)):
        if node is tree:
            return "?"
        node.replace(exp.Var(this="?"))
    return tree.sql(dialect=dialect, comments=False)


def sql_fingerprint(ast: exp.Expr, *, dialect: str) -> str:
    """``sha256:`` + hex digest of ``redact_literals`` output: groups queries by shape."""
    digest = hashlib.sha256(redact_literals(ast, dialect=dialect).encode("utf-8")).hexdigest()
    return "sha256:" + digest
