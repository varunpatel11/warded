"""Audit sinks and SQL redaction helpers. Owner: WP-6.

``JsonlSink`` appends one line per event (``AuditEvent.model_dump_json()``) under a lock,
creating the file with mode 0600 and its directory if needed; rotation is left to the
operator (logrotate ``copytruncate``). ``MemorySink`` keeps events for tests.
"""

from __future__ import annotations

from pathlib import Path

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


class JsonlSink:
    def __init__(self, path: Path) -> None:
        raise NotImplementedError("WP-6: JsonlSink")

    def emit(self, event: AuditEvent) -> None:
        raise NotImplementedError("WP-6: JsonlSink.emit")

    def close(self) -> None:
        raise NotImplementedError("WP-6: JsonlSink.close")


class StdoutSink:
    def emit(self, event: AuditEvent) -> None:
        raise NotImplementedError("WP-6: StdoutSink.emit")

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
    raise NotImplementedError("WP-6: build_sink")


def redact_literals(ast: exp.Expr, *, dialect: str) -> str:
    """SQL with every string and number literal replaced by ``?``."""
    raise NotImplementedError("WP-6: redact_literals")


def sql_fingerprint(ast: exp.Expr, *, dialect: str) -> str:
    """``sha256:`` + hex digest of ``redact_literals`` output: groups queries by shape."""
    raise NotImplementedError("WP-6: sql_fingerprint")
