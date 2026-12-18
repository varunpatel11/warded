"""WP-7 acceptance: the eval suites run green on the demo project, through the real
``Warded`` service.

Thresholds are release gates: every semantic case passing; on the attack corpus no
failure at all (so zero leaks and zero over-blocks), safe deviations listed.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from tests_paths import ATTACK_CORPUS, DEMO_DIR, SEMANTIC_CASES
from warded.evals.governance import run_attack_corpus
from warded.evals.semantic import run_semantic_cases
from warded.service import Warded

pytestmark = pytest.mark.eval


@pytest.fixture
def app(demo_data: Path) -> Iterator[Warded]:
    warded = Warded.from_project(DEMO_DIR, environ={})
    yield warded
    warded.close()


def test_semantic_cases_all_pass(app: Warded) -> None:
    if not SEMANTIC_CASES.exists():
        pytest.skip("demo/expected/semantic_cases.yaml not integrated yet")
    report = run_semantic_cases(app, SEMANTIC_CASES)
    assert report.failed == 0, report.to_markdown()


def test_attack_corpus_has_no_leaks_or_over_blocks(app: Warded, tmp_path: Path) -> None:
    if not ATTACK_CORPUS.exists():
        pytest.skip("evals/governance/attacks.yaml not integrated yet")
    report = run_attack_corpus(app, ATTACK_CORPUS, work_dir=tmp_path)
    assert report.total == 210
    assert report.leaks == 0, report.to_markdown()
    assert report.over_blocks == 0, report.to_markdown()
    assert report.failed == 0, report.to_markdown()
