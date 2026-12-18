"""Fixtures for the surface tests: MCP, REST and CLI over the real ``Warded`` service on
the demo project, with audit records kept in memory so tests can see what each surface
sent (surface, subject, auth method)."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest

from support.project import with_project
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.service import Warded, build_components

MakeDemoApp = Callable[..., tuple[Warded, MemorySink]]

_SERVER_SIDE = frozenset({"audit", "search", "resolver", "sandbox"})
"""Components the server process itself uses; any other double needs in-process tools."""


@pytest.fixture
def make_demo_app(demo_config: LoadedConfig, demo_data: Path) -> Iterator[MakeDemoApp]:
    """``make_demo_app(environ=..., components={...}, <warded.yaml section>=...)``: the real
    service on the demo project; ``components`` swaps in fault-injection doubles."""
    built: list[Warded] = []

    def _make(
        *,
        environ: Mapping[str, str] | None = None,
        components: Mapping[str, Any] | None = None,
        **project: Any,
    ) -> tuple[Warded, MemorySink]:
        config = with_project(demo_config, **project) if project else demo_config
        env = dict(environ or {})
        parts = build_components(with_project(config, audit={"sink": "none"}), environ=env)
        sink = MemorySink()
        parts.audit = sink
        for key, value in (components or {}).items():
            setattr(parts, key, value)
        if set(components or {}) - _SERVER_SIDE and parts.sandbox is not None:
            parts.sandbox.close()
            parts.sandbox = None  # an injected pipeline double runs in this process
        app = Warded(config, environ=env, components=parts)
        built.append(app)
        return app, sink

    yield _make
    for app in built:
        app.close()


@pytest.fixture
def demo_app(make_demo_app: MakeDemoApp) -> tuple[Warded, MemorySink]:
    return make_demo_app()
