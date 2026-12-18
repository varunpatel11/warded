"""Fixtures for the WP-7 eval-runner tests (fakes stand in for ``Warded`` until WP-6 lands)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from tests_paths import DEMO_DIR
from warded.config import LoadedConfig, load_project


@pytest.fixture
def demo_copy(demo_data: Path, tmp_path: Path) -> LoadedConfig:
    """A private copy of the demo project and its data, safe to damage in a test."""
    target = tmp_path / "demo"
    target.mkdir()
    for name in ("warded.yaml", "sources.yaml", "policies.yaml"):
        shutil.copy2(DEMO_DIR / name, target / name)
    shutil.copytree(DEMO_DIR / "models", target / "models")
    (target / "data").mkdir()
    for db in ("shop.sqlite", "marketing.duckdb"):
        shutil.copy2(demo_data / db, target / "data" / db)
    return load_project(target)
