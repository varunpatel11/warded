"""Helpers for tests that run the real service on a variant of the demo project."""

from __future__ import annotations

import dataclasses
from typing import Any

from warded.config import LoadedConfig

__all__ = ["DEMO_TOKENS", "with_project"]

DEMO_TOKENS = {
    "ana": "demo-ana-token",
    "mo": "demo-mo-token",
    "ada": "demo-ada-token",
    "gus": "demo-gus-token",
}
"""The demo's bearer tokens (demo/README.md); only their SHA-256 hashes are configured."""


def with_project(config: LoadedConfig, **updates: Any) -> LoadedConfig:
    """A copy of ``config`` with sections of ``warded.yaml`` changed, keeping the config
    version: ``with_project(cfg, limits={"max_rows": 12}, audit={"sink": "none"})``."""
    project = config.project
    changes: dict[str, Any] = {}
    for key, value in updates.items():
        section = getattr(project, key)
        changes[key] = section.model_copy(update=value) if isinstance(value, dict) else value
    return dataclasses.replace(config, project=project.model_copy(update=changes))
