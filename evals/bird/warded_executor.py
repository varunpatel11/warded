"""Run BIRD SQL through warded: ``bird_runner.py run --executor warded``.

For each BIRD database the executor writes a throwaway warded project under a work
directory: one SQLite source named after the ``db_id``, an ``admin`` role with a
wildcard grant and an explicit ``allow_all`` row rule, one local principal (``bird``),
federation off, audit off and generous row limits. Every query then goes through
``Warded.query_sql`` pinned to that source, exactly as an agent's SQL would: guard,
binding, governance, planning, read-only execution, result shaping and pagination.

Two numbers come out of a run (see ``bird_runner.evaluate``):

- **EX** of the predictor, with the predicted SQL executed through warded;
- **guard compatibility**: the share of gold queries warded accepts *and* answers with
  the same rows as direct SQLite execution. A refusal records warded's error code
  (for example FUNCTION_DENIED for a function missing from the allow-list).

Values are compared in warded's JSON representation: binary as ``base64:<data>``,
decimals as numbers, dates as ISO-8601 text.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import bird_runner
import yaml

from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.errors import ErrorCode, ErrorFamily, WardedError
from warded.types import Surface

SUBJECT = "bird"
ROLE = "admin"
PAGE_SIZE = 1000

AppFactory = Callable[[Path], Any]
"""Builds a ``Warded``-like app from a project directory (tests pass a fake)."""


def source_name(db_id: str) -> str:
    """A valid warded source name for a BIRD ``db_id`` (``^[a-z][a-z0-9_]{0,62}$``)."""
    name = re.sub(r"[^a-z0-9_]", "_", db_id.lower())
    if not name or not name[0].isalpha():
        name = f"db_{name}"
    return name[:63]


def write_project(
    directory: Path, db_path: Path, db_id: str, *, timeout_s: float, max_rows: int
) -> Path:
    """Write ``warded.yaml``, ``sources.yaml`` and ``policies.yaml`` for one database."""
    directory.mkdir(parents=True, exist_ok=True)
    project = {
        "version": 1,
        "name": "bird",
        "sources": "sources.yaml",
        "models": [],
        "policies": "policies.yaml",
        "identity": {"allow_local": True},
        "limits": {
            "default_page_size": min(PAGE_SIZE, max_rows),
            "max_page_size": min(PAGE_SIZE, max_rows),
            "max_rows": max_rows,
            "statement_timeout_s": timeout_s,
            "request_timeout_s": timeout_s * 2 + 5,
        },
        "federation": {"enabled": False},
        "audit": {"sink": "none", "required": False},
        "search": {"enabled": False},
    }
    sources = {
        "version": 1,
        "sources": [
            {
                "name": source_name(db_id),
                "type": "sqlite",
                "path": str(Path(db_path).resolve()),
                "description": f"BIRD mini-dev database {db_id} (CC BY-SA 4.0)",
            }
        ],
    }
    policies = {
        "version": 1,
        "roles": {
            ROLE: {
                "description": "BIRD evaluation: everything, through an explicit rule.",
                "grants": [{"path": "*", "privileges": ["discover", "query"]}],
                "row_filters": [{"name": "all_rows", "relation": "*", "rule": {"allow_all": True}}],
            }
        },
        "principals": [{"subject": SUBJECT, "roles": [ROLE]}],
    }
    for name, doc in (
        ("warded.yaml", project),
        ("sources.yaml", sources),
        ("policies.yaml", policies),
    ):
        (directory / name).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return directory / "warded.yaml"


def to_value(value: Any) -> Any:
    """Map a direct SQLite value to warded's JSON representation."""
    if isinstance(value, bytes | bytearray | memoryview):
        return "base64:" + base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, decimal.Decimal):
        return float(value)
    if isinstance(value, dt.date | dt.datetime | dt.time):
        return value.isoformat()
    if isinstance(value, list):
        return tuple(to_value(v) for v in value)
    return value


def _default_factory(project_dir: Path) -> Any:
    from warded.service import Warded

    return Warded.from_project(project_dir, environ={})


class WardedExecutor:
    """``bird_runner.Executor`` that runs SQL through ``Warded.query_sql`` as admin."""

    name = "warded"

    def __init__(
        self,
        work_dir: Path | None = None,
        *,
        max_rows: int = 100_000,
        app_factory: AppFactory | None = None,
    ) -> None:
        self._own_dir = work_dir is None
        self.work_dir = Path(work_dir or tempfile.mkdtemp(prefix="warded-bird-"))
        self.max_rows = max_rows
        self._factory = app_factory or _default_factory
        self._apps: dict[str, Any] = {}

    def __enter__(self) -> WardedExecutor:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        for app in self._apps.values():
            app.close()
        self._apps.clear()
        if self._own_dir:
            shutil.rmtree(self.work_dir, ignore_errors=True)

    def app_for(self, db_path: Path, db_id: str, timeout_s: float) -> Any:
        if db_id not in self._apps:
            directory = self.work_dir / source_name(db_id)
            write_project(directory, db_path, db_id, timeout_s=timeout_s, max_rows=self.max_rows)
            self._apps[db_id] = self._factory(directory)
        return self._apps[db_id]

    def run(self, db_path: Path, db_id: str, sql: str, timeout_s: float) -> list[tuple]:
        app = self.app_for(db_path, db_id, timeout_s)
        credentials = Credentials(surface=Surface.PYTHON, local_subject=SUBJECT)
        request = QuerySqlRequest(
            sql=sql, source=source_name(db_id), role=ROLE, page_size=min(PAGE_SIZE, self.max_rows)
        )
        try:
            page = app.query_sql(credentials, request)
            rows = list(page.rows)
            truncated = page.annotations.truncated
            while page.page.next_cursor:
                page = app.query_sql(
                    credentials, QuerySqlRequest(cursor=page.page.next_cursor, role=ROLE)
                )
                rows.extend(page.rows)
                truncated = truncated or page.annotations.truncated
        except WardedError as err:
            if err.code == ErrorCode.TIMEOUT:
                raise bird_runner.QueryTimeout(err.message) from err
            if err.family in (ErrorFamily.SOURCE_ERROR, ErrorFamily.INTERNAL):
                raise RuntimeError(f"{err.code}: {err.message}") from err
            raise bird_runner.ExecutorRefused(str(err.code), err.message) from err
        if truncated:
            raise RuntimeError(f"result truncated at max_rows={self.max_rows}")
        return [tuple(to_value(v) for v in row) for row in rows]

    def comparable(self, rows: list[tuple]) -> list[tuple]:
        return [tuple(to_value(v) for v in row) for row in rows]
