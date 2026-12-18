"""Offline tests for evals/bird/bird_runner.py: a tiny fake BIRD layout in a temp dir. No network.

`conftest.py` puts `evals/bird/` on sys.path, so the runner imports as a top-level module.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

import baseline_predictors
import bird_runner as br
import pytest

QUESTIONS = [
    {
        "question_id": 10,
        "db_id": "toy",
        "question": "How many pets are there?",
        "evidence": "",
        "SQL": "SELECT COUNT(*) FROM pets",
        "difficulty": "simple",
    },
    {
        "question_id": 11,
        "db_id": "toy",
        "question": "List the names of dogs.",
        "evidence": "dog refers to species = 'dog'",
        "SQL": "SELECT name FROM pets WHERE species = 'dog' ORDER BY name",
        "difficulty": "moderate",
    },
    {
        "question_id": 12,
        "db_id": "toy",
        "question": "Which owner has the oldest pet?",
        "evidence": "",
        "SQL": "SELECT o.name FROM owners o JOIN pets p ON p.owner_id = o.id ORDER BY p.age DESC LIMIT 1",
        "difficulty": "challenging",
    },
]


def _make_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE owners (id INTEGER PRIMARY KEY, name TEXT);
        CREATE TABLE pets (id INTEGER PRIMARY KEY, name TEXT, species TEXT, age INTEGER,
                           owner_id INTEGER REFERENCES owners(id));
        INSERT INTO owners VALUES (1, 'Ana'), (2, 'Ben');
        INSERT INTO pets VALUES (1, 'Rex', 'dog', 3, 1), (2, 'Tom', 'cat', 9, 2), (3, 'Ace', 'dog', 5, 1);
        """
    )
    con.commit()
    con.close()


@pytest.fixture
def dataset(tmp_path: Path) -> Path:
    root = tmp_path / "bird-minidev"
    _make_db(br.db_path(root, "toy"))
    (root / "MINIDEV" / "mini_dev_sqlite.json").write_text(json.dumps(QUESTIONS))
    return root


@pytest.fixture
def oracle_on(monkeypatch):
    monkeypatch.setenv("ORACLE", "1")


# ---------------------------------------------------------------- evaluation


def test_oracle_scores_100(dataset, oracle_on):
    rep = br.evaluate(dataset, baseline_predictors.oracle_predict, progress=False)
    s = rep["summary"]
    assert s["overall"] == {"n": 3, "correct": 3, "ex": 100.0, "status_counts": {"correct": 3}}
    assert list(s["by_difficulty"]) == ["simple", "moderate", "challenging"]
    assert all(b["ex"] == 100.0 for b in s["by_difficulty"].values())


def test_oracle_refuses_without_env(dataset, monkeypatch):
    monkeypatch.delenv("ORACLE", raising=False)
    with pytest.raises(NotImplementedError):
        br.evaluate(dataset, baseline_predictors.oracle_predict, progress=False)


def test_adapter_stub_raises():
    with pytest.raises(NotImplementedError):
        baseline_predictors.agent_adapter_predict("q", "", "toy", "")


def test_set_semantics_and_statuses(dataset):
    answers = {
        10: "SELECT COUNT(*) FROM pets WHERE age > 100",  # wrong value -> incorrect
        # order and duplicates are ignored -> correct
        11: "SELECT name FROM pets WHERE species='dog' UNION ALL SELECT 'Rex' ORDER BY name DESC",
        12: "SELECT nope FROM owners",  # SQL error -> pred_error
    }
    seen = {}

    def pred(question, evidence, db_id, schema_text):
        ex = br.current_example()
        seen[ex.question_id] = (db_id, "CREATE TABLE pets" in schema_text)
        return answers[ex.question_id]

    rep = br.evaluate(dataset, pred, progress=False)
    by_id = {r["question_id"]: r for r in rep["results"]}
    assert by_id[10]["status"] == "incorrect"
    assert by_id[11]["status"] == "correct"
    assert by_id[12]["status"] == "pred_error" and "no such column" in by_id[12]["error"]
    assert rep["summary"]["overall"]["ex"] == pytest.approx(33.33)
    assert rep["summary"]["by_difficulty"]["moderate"]["ex"] == 100.0
    assert seen == {10: ("toy", True), 11: ("toy", True), 12: ("toy", True)}


def test_predictor_exception_is_recorded(dataset):
    def boom(*_):
        raise ValueError("model unavailable")

    rep = br.evaluate(dataset, boom, limit=1, progress=False)
    assert rep["results"][0]["status"] == "predictor_error"
    assert "model unavailable" in rep["results"][0]["error"]


def test_timeout(dataset):
    endless = (
        "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT COUNT(*) FROM c"
    )
    rep = br.evaluate(dataset, lambda *a: endless, limit=1, timeout_s=0.3, progress=False)
    assert rep["results"][0]["status"] == "pred_timeout"
    with pytest.raises(br.QueryTimeout):
        br.execute_sql(br.db_path(dataset, "toy"), endless, timeout_s=0.2)


def test_read_only(dataset):
    with pytest.raises(sqlite3.OperationalError):
        br.execute_sql(br.db_path(dataset, "toy"), "DELETE FROM pets")


def test_filters_and_limit(dataset, oracle_on):
    pred = baseline_predictors.oracle_predict
    assert br.evaluate(dataset, pred, limit=2, progress=False)["summary"]["overall"]["n"] == 2
    assert (
        br.evaluate(dataset, pred, db_filter=["other"], progress=False)["summary"]["overall"]["n"]
        == 0
    )
    rep = br.evaluate(dataset, pred, difficulty_filter=["challenging"], progress=False)
    assert [r["question_id"] for r in rep["results"]] == [12]


def test_jsonl_question_file(dataset, tmp_path, oracle_on):
    jl = tmp_path / "q.jsonl"
    jl.write_text("\n".join(json.dumps(q) for q in QUESTIONS[:2]) + "\n")
    rep = br.evaluate(
        dataset, baseline_predictors.oracle_predict, questions_path=jl, progress=False
    )
    assert rep["summary"]["overall"]["correct"] == 2


def test_cli_run_writes_reports(dataset, tmp_path, oracle_on, capsys):
    out = tmp_path / "reports"
    rc = br.main(
        [
            "run",
            "--predictor",
            "baseline_predictors:oracle_predict",
            "--limit",
            "3",
            "--db-filter",
            "toy",
            "--cache-dir",
            str(dataset),
            "--out-dir",
            str(out),
            "--name",
            "r",
        ]
    )
    assert rc == 0
    report = json.loads((out / "r.json").read_text())
    assert report["summary"]["overall"]["ex"] == 100.0
    md = (out / "r.md").read_text()
    assert "Overall EX: 100.0%" in md and "| challenging | 1 | 1 | 100.0 |" in md
    assert "EX 100.0%" in capsys.readouterr().out


def test_cli_as_script_subprocess(dataset, tmp_path):
    """`python bird_runner.py run` must share module state with predictors that import bird_runner."""
    root = Path(br.__file__).resolve().parent
    env = {**os.environ, "ORACLE": "1"}
    out = tmp_path / "sub"
    proc = subprocess.run(
        [
            sys.executable,
            str(root / "bird_runner.py"),
            "run",
            "--predictor",
            "baseline_predictors:oracle_predict",
            "--cache-dir",
            str(dataset),
            "--out-dir",
            str(out),
            "--name",
            "s",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads((out / "s.json").read_text())["summary"]["overall"]["ex"] == 100.0


def test_load_predictor_from_file(tmp_path):
    f = tmp_path / "my_pred.py"
    f.write_text("def p(q, e, d, s):\n    return 'SELECT 1'\n")
    assert br.load_predictor(f"{f}:p")("q", "", "toy", "") == "SELECT 1"
    with pytest.raises(ValueError, match="module:function"):
        br.load_predictor("no_colon")


# ---------------------------------------------------------------- download (local file:// URLs)


def _make_archive(
    tmp_path: Path, extra: dict[str, bytes] | None = None
) -> tuple[br.ArchiveSpec, Path]:
    db = tmp_path / "src" / "toy.sqlite"
    _make_db(db)
    zpath = tmp_path / "minidev.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("minidev/MINIDEV/", "")
        zf.writestr("minidev/MINIDEV/mini_dev_sqlite.json", json.dumps(QUESTIONS))
        zf.write(db, "minidev/MINIDEV/dev_databases/toy/toy.sqlite")
        zf.writestr("minidev/MINIDEV_mysql/BIRD_dev.sql", "-- not extracted")
        zf.writestr("__MACOSX/minidev/._junk", "x")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    blob = zpath.read_bytes()
    spec = br.ArchiveSpec(url=zpath.as_uri(), size=len(blob), md5=hashlib.md5(blob).hexdigest())
    return spec, zpath


def _extra_file(tmp_path: Path) -> br.FileSpec:
    src = tmp_path / "hf.jsonl"
    src.write_text("\n".join(json.dumps(q) for q in QUESTIONS) + "\n")
    return br.FileSpec(
        url=src.as_uri(),
        sha256=hashlib.sha256(src.read_bytes()).hexdigest(),
        dest="hf-2026/mini_dev_sqlite.jsonl",
    )


def test_download_extracts_and_is_idempotent(tmp_path, monkeypatch, oracle_on):
    spec, _ = _make_archive(tmp_path)
    extra = _extra_file(tmp_path)
    cache = tmp_path / "cache"
    out = br.download(cache, archive=spec, extra_files=[extra])
    assert out == cache
    assert br.db_path(cache, "toy").exists()
    assert (cache / "MINIDEV" / "mini_dev_sqlite.json").exists()
    assert not (cache / "MINIDEV_mysql").exists() and not (cache / "__MACOSX").exists()
    assert not (cache / "_download").exists()  # archive removed by default
    marker = json.loads((cache / br.MARKER).read_text())
    assert marker["archive_md5"] == spec.md5 and "hf-2026/mini_dev_sqlite.jsonl" in marker["files"]

    calls = []
    monkeypatch.setattr(
        br, "_fetch", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError)
    )
    assert br.download(cache, archive=spec, extra_files=[extra]) == cache
    assert calls == []  # second call does no network work

    for qs in ("minidev-2024", "hf-2026"):
        rep = br.evaluate(cache, baseline_predictors.oracle_predict, questions=qs, progress=False)
        assert rep["summary"]["overall"]["ex"] == 100.0


def test_download_redoes_incomplete_cache(tmp_path):
    spec, _ = _make_archive(tmp_path)
    cache = tmp_path / "cache"
    br.download(cache, archive=spec, extra_files=[])
    br.db_path(cache, "toy").unlink()
    br.download(cache, archive=spec, extra_files=[])
    assert br.db_path(cache, "toy").exists()


def test_download_checksum_mismatch(tmp_path):
    spec, _ = _make_archive(tmp_path)
    bad = br.ArchiveSpec(url=spec.url, size=spec.size, md5="0" * 32)
    cache = tmp_path / "cache"
    with pytest.raises(br.ChecksumError, match="md5"):
        br.download(cache, archive=bad, extra_files=[])
    assert not (cache / br.MARKER).exists()
    assert not br.db_path(cache, "toy").exists()


def test_download_rejects_path_traversal(tmp_path):
    spec, _ = _make_archive(tmp_path, extra={"minidev/MINIDEV/../../evil.txt": b"x"})
    with pytest.raises(br.ChecksumError, match="unsafe"):
        br.download(tmp_path / "cache", archive=spec, extra_files=[])
    assert not (tmp_path / "evil.txt").exists()


def test_default_cache_dir(monkeypatch, tmp_path):
    monkeypatch.delenv("BIRD_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert br.default_cache_dir() == tmp_path / br.PROJECT_NAME / "bird-minidev"
    monkeypatch.setenv("BIRD_CACHE_DIR", str(tmp_path / "x"))
    assert br.default_cache_dir() == tmp_path / "x"


def test_default_project_is_warded():
    assert os.environ.get("BIRD_EVAL_PROJECT", "warded") == br.PROJECT_NAME
