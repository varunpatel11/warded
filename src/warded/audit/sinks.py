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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, TextIO

from sqlglot import exp
from sqlglot.dialects.dialect import Dialect
from sqlglot.tokenizer_core import Token, TokenType

from warded.audit.events import AuditEvent
from warded.config.models import AuditConfig
from warded.interfaces import AuditSink

__all__ = [
    "JsonlSink",
    "MemorySink",
    "NullSink",
    "RawSqlRecord",
    "StdoutSink",
    "build_sink",
    "raw_sql_record",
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
    """SQL with every string and number literal replaced by ``?``.

    Linear in the size of the query. Literals are swapped in place on a copy, never with
    ``Expr.replace``: that re-parents a node's whole argument list on every call, so
    redacting a 16,000-item IN list one literal at a time took 50 seconds (and grows with
    the square of the list)."""
    tree = ast.copy()
    if isinstance(tree, _LITERAL_TYPES):
        return "?"
    for node in list(tree.find_all(*_LITERAL_TYPES)):
        _swap(node, exp.Var(this="?"))
    return tree.sql(dialect=dialect, comments=False)


def _swap(node: exp.Expr, new: exp.Expr) -> None:
    """Put ``new`` where ``node`` is in its parent, touching only that slot."""
    parent, key, index = node.parent, node.arg_key, node.index
    if parent is None or key is None:
        return
    if index is None:
        parent.args[key] = new
    else:
        parent.args[key][index] = new
    new.parent, new.arg_key, new.index = parent, key, index


def sql_fingerprint(ast: exp.Expr, *, dialect: str) -> str:
    """``sha256:`` + hex digest of ``redact_literals`` output: groups queries by shape."""
    digest = hashlib.sha256(redact_literals(ast, dialect=dialect).encode("utf-8")).hexdigest()
    return "sha256:" + digest


# --------------------------------------------------------------------------- refused SQL

_LITERAL_TOKENS: Final = frozenset(
    t
    for t in (
        getattr(TokenType, name, None)
        for name in (
            "STRING",
            "NUMBER",
            "HEX_STRING",
            "BIT_STRING",
            "BYTE_STRING",
            "NATIONAL_STRING",
            "RAW_STRING",
            "HEREDOC_STRING",
            "UNICODE_STRING",
        )
    )
    if t is not None
)
_NAME_TOKENS: Final = frozenset({TokenType.VAR, TokenType.IDENTIFIER})
_OBJECT_KEYWORDS: Final = frozenset({"FROM", "JOIN", "INTO", "UPDATE", "TABLE", "ATTACH"})


@dataclass(frozen=True)
class RawSqlRecord:
    """What the audit log keeps of SQL that was refused before it could be parsed."""

    fingerprint: str
    sql: str | None  # token text with literals replaced by ``?``; None if untokenizable
    objects: list[str] = field(default_factory=list)


def raw_sql_record(text: str, *, dialect: str, redact: bool = True) -> RawSqlRecord:
    """Fingerprint, redacted text and named objects of caller SQL from its tokens, for
    calls refused before (or by) the guard, so blocked attempts can be searched.

    The fingerprint is ``sha256-tokens:`` over the redacted token text; when the text
    cannot even be tokenized it is ``sha256-raw:`` over the raw bytes and no text is
    kept. Objects are the dotted names after FROM, JOIN, INTO, UPDATE, TABLE, ATTACH."""
    try:
        tokens = Dialect.get_or_raise(dialect).tokenize(text)
    except Exception:  # untokenizable input (control bytes, broken quoting): hash only
        raw = text.encode("utf-8", "surrogatepass")
        return RawSqlRecord("sha256-raw:" + hashlib.sha256(raw).hexdigest(), None)
    shown = [("?" if redact and t.token_type in _LITERAL_TOKENS else t.text) for t in tokens]
    joined = " ".join(shown)
    digest = hashlib.sha256(
        " ".join("?" if t.token_type in _LITERAL_TOKENS else t.text.lower() for t in tokens).encode(
            "utf-8", "surrogatepass"
        )
    ).hexdigest()
    return RawSqlRecord("sha256-tokens:" + digest, joined, _objects(tokens))


def _objects(tokens: list[Token]) -> list[str]:
    out: list[str] = []
    for i, token in enumerate(tokens):
        if token.text.upper() not in _OBJECT_KEYWORDS:
            continue
        parts: list[str] = []
        j = i + 1
        while j < len(tokens) and tokens[j].token_type in _NAME_TOKENS:
            parts.append(tokens[j].text)
            if j + 1 < len(tokens) and tokens[j + 1].token_type is TokenType.DOT:
                j += 2
                continue
            break
        if parts:
            out.append(".".join(parts))
    return sorted(set(out))
