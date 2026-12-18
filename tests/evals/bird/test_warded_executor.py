"""The BIRD ``--executor warded`` mode, against a fake ``Warded``.

The fake runs the pinned SQL on the SQLite file and pages it two rows at a time, so the
tests cover project generation (validated by the real config loader), cursor paging,
error mapping and the guard-compatibility summary without the BIRD download. The oracle
self-test runs end to end with the real service in the manual BIRD workflow.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import bird_runner as br
import pytest
import warded_executor as wx

from warded.config import load_project
from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.results import PageInfo, QueryResult, ResultColumn
from warded.types import DataType

QUESTIONS = [
    {"question_id": 1, "db_id": "toy", "question": "n", "evidence": "", "difficulty": "simple",
     "SQL": "SELECT COUNT(*) FROM pets"},
    {"question_id": 2, "db_id": "toy", "question": "dogs", "evidence": "", "difficulty": "moderate",
     "SQL": "SELECT name, tag FROM pets WHERE species = 'dog'"},
    {"question_id": 3, "db_id": "toy", "question": "iif", "evidence": "", "difficulty": "challenging",
     "SQL": "SELECT IIF(age > 4, 'old', 'young') FROM pets"},
]  # fmt: skip


@pytest.fixture
def dataset(tmp_path: Path) -> Path:
    root = tmp_path / "bird-minidev"
    db = br.db_path(root, "toy")
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    con.executescript(
        "CREATE TABLE pets (id INTEGER PRIMARY KEY, name TEXT, species TEXT, age INTEGER, tag BLOB);"
        "INSERT INTO pets VALUES (1, 'Rex', 'dog', 3, x'01ff'), (2, 'Tom', 'cat', 9, NULL),"
        " (3, 'Ace', 'dog', 5, x'00'), (4, 'Kit', 'cat', 1, NULL), (5, 'Max', 'dog', 7, NULL);"
    )
    con.commit()
    con.close()
    (root / "MINIDEV" / "mini_dev_sqlite.json").write_text(json.dumps(QUESTIONS))
    return root


class FakeWarded:
    """Pinned SQL on the SQLite file, two rows per page; IIF is 'not on the allow-list'."""

    def __init__(self, project_dir: Path) -> None:
        self.config = load_project(project_dir)
        src = self.config.sources.sources[0]
        self.source = src.name
        self.path = self.config.resolve(src.path)  # type: ignore[union-attr]
        self.calls: list[QuerySqlRequest] = []
        self._pending: dict[str, tuple[list[list[Any]], int]] = {}
        self.closed = False

    def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
        assert credentials.local_subject == wx.SUBJECT
        assert request.role == wx.ROLE
        self.calls.append(request)
        if request.cursor:
            rows, offset = self._pending.pop(request.cursor)
        else:
            assert request.source == self.source
            sql = request.sql or ""
            if "IIF" in sql.upper():
                raise WardedError(ErrorCode.FUNCTION_DENIED, "function iif is not allowed")
            con = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)
            try:
                rows = [[wx.to_value(v) for v in r] for r in con.execute(sql).fetchall()]
            finally:
                con.close()
            offset = 0
        page = rows[offset : offset + 2]
        more = offset + 2 < len(rows)
        cursor = None
        if more:
            cursor = f"c{len(self.calls)}"
            self._pending[cursor] = (rows, offset + 2)
        return QueryResult(
            query_id="q",
            columns=[ResultColumn(name=f"c{i}", type=DataType.OPAQUE) for i in range(len(page[0]) if page else 0)],
            rows=page,
            page=PageInfo(offset=offset, page_size=2, returned=len(page), has_more=more, next_cursor=cursor),
        )  # fmt: skip

    def close(self) -> None:
        self.closed = True


def test_source_name_is_a_valid_warded_name() -> None:
    assert wx.source_name("california_schools") == "california_schools"
    assert wx.source_name("Formula-1") == "formula_1"
    assert wx.source_name("9lives") == "db_9lives"


def test_generated_project_passes_the_config_loader(tmp_path: Path, dataset: Path) -> None:
    db = br.db_path(dataset, "toy")
    wx.write_project(tmp_path / "proj", db, "toy", timeout_s=5.0, max_rows=500)
    config = load_project(tmp_path / "proj")
    assert [s.name for s in config.sources.sources] == ["toy"]
    assert config.project.identity.allow_local is True
    assert config.project.limits.max_rows == 500
    assert config.project.limits.statement_timeout_s == 5.0
    assert config.policies.principals[0].roles == ["admin"]
    assert config.models == ()


def test_oracle_through_warded_reports_ex_and_guard_compatibility(
    dataset: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORACLE", "1")
    import baseline_predictors

    apps: list[FakeWarded] = []

    def factory(project_dir: Path) -> FakeWarded:
        apps.append(FakeWarded(project_dir))
        return apps[-1]

    with wx.WardedExecutor(tmp_path / "work", app_factory=factory) as executor:
        rep = br.evaluate(
            dataset, baseline_predictors.oracle_predict, progress=False, executor=executor
        )
    by_id = {r["question_id"]: r for r in rep["results"]}
    assert by_id[1]["status"] == "correct" and by_id[1]["guard"] == "compatible"
    # 3 rows over two pages; blobs compare as base64 on both sides
    assert by_id[2]["status"] == "correct" and by_id[2]["guard"] == "compatible"
    assert by_id[3]["status"] == "pred_error" and by_id[3]["guard"] == "refused"
    assert by_id[3]["guard_code"] == "FUNCTION_DENIED"
    guard = rep["summary"]["guard_compatibility"]
    assert guard == {
        "n": 3,
        "compatible": 2,
        "pct": 66.67,
        "status_counts": {"compatible": 2, "refused": 1},
    }
    assert rep["config"]["executor"] == "warded"
    assert len(apps) == 1 and apps[0].closed  # one project per database, closed at the end
    assert any(c.cursor for c in apps[0].calls)
    md = br.render_markdown(rep)
    assert "Guard compatibility: 66.67%" in md and "refused=1" in md


def test_timeouts_map_to_pred_timeout(dataset: Path, tmp_path: Path) -> None:
    class SlowWarded(FakeWarded):
        def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
            raise WardedError(ErrorCode.TIMEOUT, "statement timed out")

    with wx.WardedExecutor(tmp_path / "work", app_factory=SlowWarded) as executor:
        rep = br.evaluate(
            dataset, lambda *a: "SELECT 1", limit=1, progress=False, executor=executor
        )
    item = rep["results"][0]
    assert item["status"] == "pred_timeout" and item["guard"] == "timeout"


def test_sqlite_executor_reports_no_guard_block(
    dataset: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ORACLE", "1")
    import baseline_predictors

    rep = br.evaluate(dataset, baseline_predictors.oracle_predict, progress=False)
    assert "guard_compatibility" not in rep["summary"]
    assert rep["config"]["executor"] == "sqlite"
    assert "Guard compatibility" not in br.render_markdown(rep)
