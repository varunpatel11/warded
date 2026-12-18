"""BIRD mini-dev text-to-SQL evaluation runner (SQLite, execution accuracy).

Optional, standalone harness. The dataset is never vendored: ``download`` fetches it
at run time into a cache directory, verifies it and extracts only the SQLite part.

    python bird_runner.py download
    ORACLE=1 python bird_runner.py run --predictor baseline_predictors:oracle_predict --limit 20
    ORACLE=1 uv run python bird_runner.py run --predictor baseline_predictors:oracle_predict \\
        --executor warded --limit 20      # through warded's query_sql + guard compatibility

A predictor is any callable ``(question, evidence, db_id, schema_text) -> sql``.

BIRD mini-dev is (c) the BIRD team, licensed CC BY-SA 4.0. See README.md.
Standard library only (``--executor warded`` imports the warded package lazily).
"""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import datetime as _dt
import hashlib
import importlib
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import time
import urllib.request
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Protocol

PROJECT_NAME = os.environ.get("BIRD_EVAL_PROJECT", "warded")
DATASET_DIRNAME = "bird-minidev"
DIFFICULTIES = ("simple", "moderate", "challenging")
DEFAULT_TIMEOUT_S = 30.0  # BIRD's own evaluator uses 30 s per query (func_timeout)

Predictor = Callable[[str, str, str, str], str]


class Executor(Protocol):
    """Runs SQL somewhere other than a raw SQLite connection (e.g. through warded).

    ``run`` returns rows in the executor's own value representation and raises
    ``QueryTimeout`` on a deadline or ``ExecutorRefused`` when a guard refuses the SQL.
    ``comparable`` maps rows from direct SQLite execution into that representation, so
    the two can be compared with ``results_match``.
    """

    name: str

    def run(self, db_path: Path, db_id: str, sql: str, timeout_s: float) -> list[tuple]: ...

    def comparable(self, rows: list[tuple]) -> list[tuple]: ...


class ExecutorRefused(Exception):  # noqa: N818 - a refusal, not a fault
    """The executor's guard refused the SQL; ``code`` is its error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


# --------------------------------------------------------------------------- sources


@dataclass(frozen=True)
class ArchiveSpec:
    """A zip archive to fetch, verify and partially extract."""

    url: str
    size: int | None
    md5: str | None
    sha256: str | None = None
    member_prefix: str = "minidev/MINIDEV/"  # only members under this prefix are extracted
    strip_prefix: str = "minidev/"  # removed from member names on extract


@dataclass(frozen=True)
class FileSpec:
    """A single small file to fetch and verify by sha256."""

    url: str
    sha256: str
    dest: str  # path relative to the dataset dir


# Official BIRD mini-dev archive (the "Download" link on github.com/bird-bench/mini_dev).
# ~801 MB zip: SQLite DBs + question JSON for SQLite/MySQL/PostgreSQL + MySQL/PG dumps.
# Size and MD5 are pinned from the server's Content-Length and ETag (Aliyun OSS returns the
# MD5 as ETag for single-part uploads); Last-Modified 2024-06-20.
MINIDEV_ARCHIVE = ArchiveSpec(
    url="https://bird-bench.oss-cn-beijing.aliyuncs.com/minidev.zip",
    size=800_943_648,
    md5="7beb6dab11e65f0fde563e644a1ea319",
)

# 2026 re-annotated questions (same 11 SQLite DBs, new question/evidence/gold SQL),
# published on Hugging Face without databases. Pinned to a revision + sha256 from its manifest.
HF_2026_REVISION = "5b256b5a9c17478f06ed6912612e9a14d17065c8"
HF_2026_SQLITE = FileSpec(
    url=(
        "https://huggingface.co/datasets/birdsql/bird_mini_dev/resolve/"
        f"{HF_2026_REVISION}/data/mini_dev_sqlite.jsonl"
    ),
    sha256="926af2a0d1b47e5d0d15a7aa8a34d4721007f4550a881555b6a89496b54a2606",
    dest="hf-2026/mini_dev_sqlite.jsonl",
)

# question-set name -> path relative to the dataset dir
QUESTION_SETS = {
    "minidev-2024": "MINIDEV/mini_dev_sqlite.json",
    "hf-2026": HF_2026_SQLITE.dest,
}
MARKER = ".complete.json"


def default_cache_dir() -> Path:
    """``$BIRD_CACHE_DIR`` or ``$XDG_CACHE_HOME/<project>/bird-minidev`` (default ``~/.cache``)."""
    if env := os.environ.get("BIRD_CACHE_DIR"):
        return Path(env).expanduser()
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / PROJECT_NAME / DATASET_DIRNAME


# --------------------------------------------------------------------------- download


class ChecksumError(RuntimeError):
    pass


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _fetch(url: str, dest: Path, *, chunk: int = 1 << 20) -> tuple[int, str, str]:
    """Stream ``url`` to ``dest`` (via a .part file). Returns (size, md5, sha256)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    md5, sha = hashlib.md5(), hashlib.sha256()
    size = 0
    req = urllib.request.Request(url, headers={"User-Agent": "bird-eval-runner/1.0"})
    with urllib.request.urlopen(req) as resp, open(part, "wb") as out:
        total = int(resp.headers.get("Content-Length") or 0)
        last = time.monotonic()
        while block := resp.read(chunk):
            out.write(block)
            md5.update(block)
            sha.update(block)
            size += len(block)
            if total and time.monotonic() - last > 5:
                _log(f"  {size / 1e6:,.0f} / {total / 1e6:,.0f} MB")
                last = time.monotonic()
    part.replace(dest)
    return size, md5.hexdigest(), sha.hexdigest()


def _hash_file(path: Path) -> tuple[int, str, str]:
    md5, sha = hashlib.md5(), hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            md5.update(block)
            sha.update(block)
    return path.stat().st_size, md5.hexdigest(), sha.hexdigest()


def _verify(
    name: str, got: tuple[int, str, str], size: int | None, md5: str | None, sha256: str | None
) -> None:
    g_size, g_md5, g_sha = got
    problems = []
    if size is not None and g_size != size:
        problems.append(f"size {g_size} != expected {size}")
    if md5 and g_md5 != md5.lower():
        problems.append(f"md5 {g_md5} != expected {md5}")
    if sha256 and g_sha != sha256.lower():
        problems.append(f"sha256 {g_sha} != expected {sha256}")
    if problems:
        raise ChecksumError(f"{name}: " + "; ".join(problems))


def _safe_extract(zf: zipfile.ZipFile, spec: ArchiveSpec, target: Path) -> list[str]:
    """Extract members under ``spec.member_prefix``; reject path traversal."""
    root = target.resolve()
    written: list[str] = []
    for info in zf.infolist():
        name = info.filename
        if not name.startswith(spec.member_prefix) or "__MACOSX" in name:
            continue
        rel = PurePosixPath(
            name[len(spec.strip_prefix) :] if name.startswith(spec.strip_prefix) else name
        )
        if rel.is_absolute() or ".." in rel.parts:
            raise ChecksumError(f"unsafe path in archive: {name!r}")
        out = (root / Path(*rel.parts)).resolve()
        if root not in out.parents and out != root:
            raise ChecksumError(f"unsafe path in archive: {name!r}")
        if info.is_dir():
            out.mkdir(parents=True, exist_ok=True)
            continue
        out.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        written.append(rel.as_posix())
    if not written:
        raise ChecksumError(f"archive has no members under {spec.member_prefix!r}")
    return written


def download(
    cache_dir: Path | str | None = None,
    *,
    archive: ArchiveSpec = MINIDEV_ARCHIVE,
    extra_files: Sequence[FileSpec] = (HF_2026_SQLITE,),
    force: bool = False,
    keep_archive: bool = False,
) -> Path:
    """Fetch, verify and extract BIRD mini-dev (SQLite part) into ``cache_dir``. Idempotent.

    Returns the dataset dir. A completed download leaves ``.complete.json``; a later call
    with the same archive spec returns immediately unless ``force`` is set.
    """
    target = Path(cache_dir).expanduser() if cache_dir else default_cache_dir()
    target.mkdir(parents=True, exist_ok=True)
    marker = target / MARKER

    if marker.exists() and not force:
        info = json.loads(marker.read_text())
        missing = [p for p in info.get("files", []) if not (target / p).exists()]
        if (
            info.get("archive_url") == archive.url
            and info.get("archive_md5") == archive.md5
            and not missing
        ):
            _log(f"BIRD mini-dev already present at {target} (use --force to re-download)")
            return target
        _log("Cache incomplete or from a different source; re-downloading")
    marker.unlink(missing_ok=True)

    zip_path = target / "_download" / Path(archive.url).name
    if zip_path.exists() and not force:
        _log(f"Verifying existing archive {zip_path}")
        got = _hash_file(zip_path)
    else:
        size_txt = f" ({archive.size / 1e6:,.0f} MB)" if archive.size else ""
        _log(f"Downloading {archive.url}{size_txt}")
        got = _fetch(archive.url, zip_path)
    try:
        _verify(zip_path.name, got, archive.size, archive.md5, archive.sha256)
    except ChecksumError:
        zip_path.unlink(missing_ok=True)
        raise
    archive_size, _, archive_sha256 = got

    _log(f"Extracting {archive.member_prefix} -> {target}")
    with zipfile.ZipFile(zip_path) as zf:
        files = _safe_extract(zf, archive, target)

    for spec in extra_files:
        dest = target / spec.dest
        _log(f"Downloading {spec.url}")
        got = _fetch(spec.url, dest)
        try:
            _verify(spec.dest, got, None, None, spec.sha256)
        except ChecksumError:
            dest.unlink(missing_ok=True)
            raise
        files.append(spec.dest)

    if not keep_archive:
        shutil.rmtree(target / "_download", ignore_errors=True)

    marker.write_text(
        json.dumps(
            {
                "archive_url": archive.url,
                "archive_size": archive_size,
                "archive_md5": archive.md5,
                "archive_sha256_observed": archive_sha256,
                "extra_files": {s.dest: {"url": s.url, "sha256": s.sha256} for s in extra_files},
                "files": files,
                "completed_at": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
            },
            indent=2,
        )
    )
    _log(f"Done: {len(files)} files in {target}")
    return target


# --------------------------------------------------------------------------- dataset


@dataclass
class Example:
    question_id: Any
    db_id: str
    question: str
    evidence: str
    gold_sql: str
    difficulty: str
    raw: dict = field(default_factory=dict, repr=False)


def load_examples(path: Path | str) -> list[Example]:
    """Load BIRD question records from a .json array or a .jsonl file."""
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonl":
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    else:
        rows = json.loads(text)
    return [
        Example(
            question_id=r.get("question_id", i),
            db_id=r["db_id"],
            question=r["question"],
            evidence=r.get("evidence") or "",
            gold_sql=r["SQL"],
            difficulty=(r.get("difficulty") or "unknown").lower(),
            raw=r,
        )
        for i, r in enumerate(rows)
    ]


def db_path(dataset_dir: Path | str, db_id: str) -> Path:
    return Path(dataset_dir) / "MINIDEV" / "dev_databases" / db_id / f"{db_id}.sqlite"


def _connect_ro(path: Path) -> sqlite3.Connection:
    if not path.exists():
        raise FileNotFoundError(f"SQLite DB not found: {path} (run `download` first?)")
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, check_same_thread=False)


def schema_text(path: Path | str) -> str:
    """CREATE statements for every table and view in a SQLite DB (BIRD-style schema prompt)."""
    con = _connect_ro(Path(path))
    try:
        rows = con.execute(
            "SELECT sql FROM sqlite_master WHERE type IN ('table','view') AND sql IS NOT NULL "
            "AND name NOT LIKE 'sqlite_%' ORDER BY type, name"
        ).fetchall()
    finally:
        con.close()
    return "\n\n".join(r[0].strip() + ";" for r in rows)


# --------------------------------------------------------------------------- execution


class QueryTimeout(Exception):  # noqa: N818 - public name kept for callers
    pass


def execute_sql(path: Path | str, sql: str, timeout_s: float = DEFAULT_TIMEOUT_S) -> list[tuple]:
    """Run ``sql`` read-only on a SQLite DB, aborting after ``timeout_s`` (execute + fetch)."""
    con = _connect_ro(Path(path))
    deadline = time.monotonic() + timeout_s
    con.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)
    try:
        return con.execute(sql).fetchall()
    except sqlite3.OperationalError as exc:
        if time.monotonic() > deadline:
            raise QueryTimeout(f"query exceeded {timeout_s:g}s") from exc
        raise
    finally:
        con.close()


def results_match(predicted: Iterable[tuple], gold: Iterable[tuple]) -> bool:
    """BIRD EX: set equality of result rows (row order and duplicates ignored)."""
    return set(map(tuple, predicted)) == set(map(tuple, gold))


# --------------------------------------------------------------------------- predictors

_current: contextvars.ContextVar[Example | None] = contextvars.ContextVar(
    "bird_current_example", default=None
)


def current_example() -> Example | None:
    """The example being predicted (set by the runner). Used by the oracle self-test only;
    real predictors must not read the gold SQL."""
    return _current.get()


def load_predictor(spec: str) -> Predictor:
    """Resolve ``module:function`` or ``path/to/file.py:function``."""
    mod_name, sep, attr = spec.rpartition(":")
    if not sep or not mod_name or not attr:
        raise ValueError(f"predictor must look like 'module:function', got {spec!r}")
    if mod_name.endswith(".py") or os.sep in mod_name or "/" in mod_name:
        file = Path(mod_name).resolve()
        mspec = importlib.util.spec_from_file_location(file.stem, file)
        if mspec is None or mspec.loader is None:
            raise ImportError(f"cannot load {file}")
        module = importlib.util.module_from_spec(mspec)
        mspec.loader.exec_module(module)
    else:
        if str(Path.cwd()) not in sys.path:
            sys.path.insert(0, str(Path.cwd()))
        module = importlib.import_module(mod_name)
    fn = getattr(module, attr)
    if not callable(fn):
        raise TypeError(f"{spec} is not callable")
    return fn


# --------------------------------------------------------------------------- run


def _pct(correct: int, n: int) -> float:
    return round(100.0 * correct / n, 2) if n else 0.0


def evaluate(
    dataset_dir: Path | str,
    predictor: Predictor,
    *,
    questions: str = "minidev-2024",
    questions_path: Path | str | None = None,
    limit: int | None = None,
    db_filter: Sequence[str] | None = None,
    difficulty_filter: Sequence[str] | None = None,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    predictor_name: str = "",
    progress: bool = True,
    executor: Executor | None = None,
) -> dict:
    """Run ``predictor`` over the selected examples and return the report dict.

    With an ``executor`` (``--executor warded``) the predicted SQL runs through it instead
    of a raw connection, and every item also records ``guard``: whether the gold SQL is
    accepted by the executor and returns the same rows as direct execution
    (``compatible``, ``mismatch``, ``refused``, ``timeout`` or ``error``).
    """
    dataset_dir = Path(dataset_dir)
    qpath = Path(questions_path) if questions_path else dataset_dir / QUESTION_SETS[questions]
    if not qpath.exists():
        raise FileNotFoundError(f"question file not found: {qpath} (run `download` first?)")
    examples = load_examples(qpath)
    if db_filter:
        wanted = set(db_filter)
        examples = [e for e in examples if e.db_id in wanted]
    if difficulty_filter:
        wanted_d = {d.lower() for d in difficulty_filter}
        examples = [e for e in examples if e.difficulty in wanted_d]
    if limit is not None:
        examples = examples[: max(limit, 0)]

    schemas: dict[str, str] = {}
    items: list[dict] = []
    started = time.monotonic()
    for i, ex in enumerate(examples, 1):
        dbp = db_path(dataset_dir, ex.db_id)
        item: dict[str, Any] = {
            "question_id": ex.question_id,
            "db_id": ex.db_id,
            "difficulty": ex.difficulty,
            "question": ex.question,
            "gold_sql": ex.gold_sql,
            "predicted_sql": None,
            "status": None,
            "correct": False,
            "error": None,
        }
        if ex.db_id not in schemas:
            schemas[ex.db_id] = schema_text(dbp)

        t0 = time.monotonic()
        token = _current.set(ex)
        try:
            pred = predictor(ex.question, ex.evidence, ex.db_id, schemas[ex.db_id])
        except NotImplementedError:
            raise  # a placeholder predictor: abort the whole run with its message
        except Exception as exc:
            item.update(status="predictor_error", error=f"{type(exc).__name__}: {exc}")
            pred = None
        finally:
            _current.reset(token)
        item["predict_s"] = round(time.monotonic() - t0, 3)

        if pred is not None:
            item["predicted_sql"] = pred = str(pred).strip()
            try:
                gold_rows = execute_sql(dbp, ex.gold_sql, timeout_s)
            except Exception as exc:
                item.update(status="gold_error", error=f"{type(exc).__name__}: {exc}")
            else:
                if executor is not None:
                    item.update(
                        _guard_check(executor, dbp, ex.db_id, ex.gold_sql, gold_rows, timeout_s)
                    )
                    gold_rows = executor.comparable(gold_rows)
                t1 = time.monotonic()
                try:
                    if executor is None:
                        pred_rows = execute_sql(dbp, pred, timeout_s)
                    else:
                        pred_rows = executor.run(dbp, ex.db_id, pred, timeout_s)
                except QueryTimeout as exc:
                    item.update(status="pred_timeout", error=str(exc))
                except Exception as exc:
                    item.update(status="pred_error", error=f"{type(exc).__name__}: {exc}")
                else:
                    ok = results_match(pred_rows, gold_rows)
                    item.update(
                        status="correct" if ok else "incorrect",
                        correct=ok,
                        pred_rows=len(pred_rows),
                        gold_rows=len(gold_rows),
                    )
                item["exec_s"] = round(time.monotonic() - t1, 3)
        items.append(item)
        if progress and (i % 10 == 0 or i == len(examples)):
            acc = _pct(sum(it["correct"] for it in items), len(items))
            _log(f"  [{i}/{len(examples)}] running EX {acc}%")

    return {
        "benchmark": "BIRD mini-dev (SQLite)",
        "metric": "EX (execution accuracy: set equality of result rows)",
        "config": {
            "dataset_dir": str(dataset_dir),
            "question_set": questions if not questions_path else str(qpath),
            "predictor": predictor_name,
            "limit": limit,
            "db_filter": list(db_filter) if db_filter else None,
            "difficulty_filter": list(difficulty_filter) if difficulty_filter else None,
            "timeout_s": timeout_s,
            "executor": executor.name if executor is not None else "sqlite",
        },
        "created_at": _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        "duration_s": round(time.monotonic() - started, 2),
        "summary": summarize(items),
        "results": items,
        "attribution": "BIRD mini-dev, (c) the BIRD team, CC BY-SA 4.0 (Li et al., NeurIPS 2023).",
    }


def _guard_check(
    executor: Executor,
    dbp: Path,
    db_id: str,
    gold_sql: str,
    gold_rows: list[tuple],
    timeout_s: float,
) -> dict[str, Any]:
    """Guard compatibility: the gold SQL through the executor equals direct execution."""
    try:
        rows = executor.run(dbp, db_id, gold_sql, timeout_s)
    except ExecutorRefused as exc:
        return {"guard": "refused", "guard_code": exc.code, "guard_error": str(exc)}
    except QueryTimeout as exc:
        return {"guard": "timeout", "guard_error": str(exc)}
    except Exception as exc:
        return {"guard": "error", "guard_error": f"{type(exc).__name__}: {exc}"}
    ok = results_match(rows, executor.comparable(gold_rows))
    return {"guard": "compatible" if ok else "mismatch"}


def summarize(items: Sequence[dict]) -> dict:
    def block(rows: Sequence[dict]) -> dict:
        n = len(rows)
        correct = sum(r["correct"] for r in rows)
        statuses: dict[str, int] = {}
        for r in rows:
            statuses[r["status"]] = statuses.get(r["status"], 0) + 1
        return {"n": n, "correct": correct, "ex": _pct(correct, n), "status_counts": statuses}

    order = [d for d in DIFFICULTIES if any(r["difficulty"] == d for r in items)]
    order += sorted({r["difficulty"] for r in items} - set(DIFFICULTIES))
    out = {
        "overall": block(items),
        "by_difficulty": {d: block([r for r in items if r["difficulty"] == d]) for d in order},
        "by_db": {
            db: block([r for r in items if r["db_id"] == db])
            for db in sorted({r["db_id"] for r in items})
        },
    }
    guarded = [r for r in items if "guard" in r]
    if guarded:
        counts: dict[str, int] = {}
        for r in guarded:
            counts[r["guard"]] = counts.get(r["guard"], 0) + 1
        compatible = counts.get("compatible", 0)
        out["guard_compatibility"] = {
            "n": len(guarded),
            "compatible": compatible,
            "pct": _pct(compatible, len(guarded)),
            "status_counts": counts,
        }
    return out


def render_markdown(report: dict) -> str:
    s, c = report["summary"], report["config"]
    lines = [
        f"# {report['benchmark']} - EX report",
        "",
        f"- Predictor: `{c['predictor'] or 'n/a'}`; executor: `{c.get('executor', 'sqlite')}`",
        f"- Question set: `{c['question_set']}`; limit: {c['limit']};"
        f" DB filter: {c['db_filter'] or 'all'}",
        f"- Per-query timeout: {c['timeout_s']:g}s; run time: {report['duration_s']}s;"
        f" created {report['created_at']}",
        "",
        f"**Overall EX: {s['overall']['ex']}%** ({s['overall']['correct']}/{s['overall']['n']})",
        "",
    ]
    if "guard_compatibility" in s:
        g = s["guard_compatibility"]
        counts = ", ".join(f"{k}={v}" for k, v in sorted(g["status_counts"].items()))
        lines += [
            f"**Guard compatibility: {g['pct']}%** ({g['compatible']}/{g['n']}): gold SQL"
            f" accepted by the executor and equal to direct execution ({counts})",
            "",
        ]
    lines += [
        "| Difficulty | N | Correct | EX % |",
        "|---|---:|---:|---:|",
    ]
    for d, b in s["by_difficulty"].items():
        lines.append(f"| {d} | {b['n']} | {b['correct']} | {b['ex']} |")
    lines.append(
        f"| **all** | {s['overall']['n']} | {s['overall']['correct']} | {s['overall']['ex']} |"
    )
    lines += [
        "",
        "Status counts: "
        + ", ".join(f"{k}={v}" for k, v in sorted(s["overall"]["status_counts"].items())),
    ]
    lines += ["", f"_{report['attribution']}_", ""]
    return "\n".join(lines)


def write_report(report: dict, out_dir: Path | str, stem: str | None = None) -> tuple[Path, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = stem or "bird_report_" + _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    jpath, mpath = out / f"{stem}.json", out / f"{stem}.md"
    jpath.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    mpath.write_text(render_markdown(report), encoding="utf-8")
    return jpath, mpath


# --------------------------------------------------------------------------- CLI


def _csv(values: list[str] | None) -> list[str] | None:
    if not values:
        return None
    return [v.strip() for chunk in values for v in chunk.split(",") if v.strip()]


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bird_runner", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser(
        "download", help="fetch, verify and extract BIRD mini-dev (SQLite) into the cache"
    )
    d.add_argument("--cache-dir", type=Path, default=None, help=f"default: {default_cache_dir()}")
    d.add_argument("--force", action="store_true", help="re-download even if present")
    d.add_argument(
        "--keep-archive", action="store_true", help="keep the ~801 MB zip after extraction"
    )

    r = sub.add_parser("run", help="evaluate a predictor and write JSON + markdown reports")
    r.add_argument("--predictor", required=True, help="module:function or path/to/file.py:function")
    r.add_argument(
        "--limit", type=int, default=None, help="evaluate only the first N selected questions"
    )
    r.add_argument(
        "--db-filter", action="append", default=None, help="db_id(s), comma-separated or repeated"
    )
    r.add_argument(
        "--difficulty",
        action="append",
        default=None,
        help="simple/moderate/challenging (repeatable)",
    )
    r.add_argument(
        "--questions",
        choices=sorted(QUESTION_SETS),
        default="minidev-2024",
        help="question set: minidev-2024 (in the archive, default) or hf-2026 (re-annotated)",
    )
    r.add_argument(
        "--questions-file",
        type=Path,
        default=None,
        help="override: custom .json/.jsonl question file",
    )
    r.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="per-query timeout in seconds"
    )
    r.add_argument(
        "--cache-dir", type=Path, default=None, help="dataset dir (default: as for download)"
    )
    r.add_argument("--out-dir", type=Path, default=Path("reports"))
    r.add_argument(
        "--name", default=None, help="report file stem (default: bird_report_<timestamp>)"
    )
    r.add_argument(
        "--executor",
        choices=["sqlite", "warded"],
        default="sqlite",
        help="sqlite: raw read-only connection (default); warded: run SQL through warded's"
        " query_sql as admin and also report guard compatibility (needs the warded package)",
    )
    r.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="warded executor: where generated per-database projects live (default: temp dir)",
    )

    a = p.parse_args(argv)
    if a.cmd == "download":
        download(a.cache_dir, force=a.force, keep_archive=a.keep_archive)
        return 0

    dataset_dir = a.cache_dir.expanduser() if a.cache_dir else default_cache_dir()
    with contextlib.ExitStack() as stack:
        executor: Executor | None = None
        if a.executor == "warded":
            import warded_executor  # sibling module; imports the warded package

            executor = stack.enter_context(warded_executor.WardedExecutor(work_dir=a.work_dir))
        report = evaluate(
            dataset_dir,
            load_predictor(a.predictor),
            questions=a.questions,
            questions_path=a.questions_file,
            limit=a.limit,
            db_filter=_csv(a.db_filter),
            difficulty_filter=_csv(a.difficulty),
            timeout_s=a.timeout,
            predictor_name=a.predictor,
            executor=executor,
        )
    jpath, mpath = write_report(report, a.out_dir, a.name)
    o = report["summary"]["overall"]
    line = f"EX {o['ex']}% ({o['correct']}/{o['n']})"
    if g := report["summary"].get("guard_compatibility"):
        line += f"  guard compatibility {g['pct']}% ({g['compatible']}/{g['n']})"
    print(f"{line}  report: {jpath}  summary: {mpath}")
    return 0


if __name__ == "__main__":
    # Run through the importable module, not __main__, so predictors that
    # `import bird_runner` share its state (e.g. current_example()).
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import bird_runner as _self

    sys.exit(_self.main())
