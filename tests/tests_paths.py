"""Repository paths for tests (importable thanks to ``pythonpath = ["tests"]``)."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "demo"
ATTACK_CORPUS = REPO_ROOT / "evals" / "governance" / "attacks.yaml"
SEMANTIC_CASES = DEMO_DIR / "expected" / "semantic_cases.yaml"
