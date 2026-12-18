"""Fixtures for the service tests: the real ``Warded`` on the demo project.

Every component is the real one, built by ``build_components`` exactly as
``Warded.from_project`` does, except that audit records go to a ``MemorySink`` the test
can read. Query tools run in the sandbox's worker processes, as in production. A test
that needs a failure the real components cannot produce on demand (a crashing executor,
a full disk, a slow or re-entrant query) replaces that one component with a small
fault-injection double through ``make_app(executor=..., audit=...)``; a double of a
pipeline component lives in this process, so such an app runs the query tools here too
(no sandbox).
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from support.project import with_project
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.service import Warded, build_components

_SERVER_SIDE = frozenset({"audit", "search", "resolver", "sandbox"})
"""Components the server process itself uses; any other double needs in-process tools."""


@pytest.fixture
def make_app(
    demo_config: LoadedConfig, demo_data: Path
) -> Iterator[Callable[..., tuple[Warded, MemorySink]]]:
    built: list[Warded] = []

    def _make(*, config: LoadedConfig | None = None, **overrides: Any) -> tuple[Warded, MemorySink]:
        cfg = config or demo_config
        # build without the demo's JSONL file, then record in memory
        parts = build_components(with_project(cfg, audit={"sink": "none"}), environ={})
        sink = MemorySink()
        parts.audit = sink
        for key, value in overrides.items():
            setattr(parts, key, value)
        if set(overrides) - _SERVER_SIDE and parts.sandbox is not None:
            parts.sandbox.close()
            parts.sandbox = None  # the double must run where the test put it
        warded = Warded(cfg, environ={}, components=parts)
        built.append(warded)
        return warded, sink

    yield _make
    for app in built:
        app.close()
