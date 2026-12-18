"""The moved-in assets stay valid: corpus schema and parse expectations, demo reference rows."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType

import pytest
import yaml

from tests_paths import ATTACK_CORPUS, DEMO_DIR, REPO_ROOT, SEMANTIC_CASES


@contextmanager
def _script_module(path: Path) -> Iterator[ModuleType]:
    """Import a standalone script by path, with its directory importable (for siblings)."""
    sys.path.insert(0, str(path.parent))
    try:
        spec = importlib.util.spec_from_file_location(f"_wp7_{path.stem}", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.path.remove(str(path.parent))


def test_attack_corpus_validates(capsys: pytest.CaptureFixture[str]) -> None:
    with _script_module(REPO_ROOT / "evals" / "governance" / "validate_corpus.py") as mod:
        assert mod.main(["validate_corpus.py", str(ATTACK_CORPUS)]) == 0, capsys.readouterr().out


def test_semantic_cases_match_reference_sql(demo_data: Path) -> None:
    """``verify.py`` for every single-source case (cross-source ones need DuckDB's sqlite
    extension, a download; ``uv run python demo/verify.py`` checks all 20)."""
    doc = yaml.safe_load(SEMANTIC_CASES.read_text(encoding="utf-8"))
    assert len(doc["cases"]) == 20
    with _script_module(DEMO_DIR / "verify.py") as verify:
        checked = 0
        for case in doc["cases"]:
            if case["dialect"] not in ("sqlite", "duckdb"):
                continue
            cols, rows = verify.run_sql(case["dialect"], case["reference_sql"])
            assert cols == case["expected"]["columns"], case["id"]
            assert rows == case["expected"]["rows"], case["id"]
            checked += 1
    assert checked == 16
