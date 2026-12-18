"""Shared fixtures. Architect-owned: work packages add fixtures in their own test folders.

Markers:

- ``@pytest.mark.pending("WP-n")``: an acceptance test for a component that is not
  built yet. It becomes ``xfail(raises=NotImplementedError, strict=True)``, so it
  passes while the stub raises NotImplementedError, fails on any other error, and
  fails when it starts passing (XPASS): remove the marker when you implement.
- ``postgres`` / ``mysql``: run only when WARDED_TEST_POSTGRES_URL / WARDED_TEST_MYSQL_URL
  is set (CI service containers).
- ``network``: run only when WARDED_NETWORK_TESTS=1.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from tests_paths import DEMO_DIR
from warded.config import LoadedConfig, load_project
from warded.context import CallContext, Principal, new_query_id
from warded.types import AuthMethod, Surface

DEMO_DATA = DEMO_DIR / "data"


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    env_gates = {
        "postgres": "WARDED_TEST_POSTGRES_URL",
        "mysql": "WARDED_TEST_MYSQL_URL",
    }
    for item in items:
        pending = item.get_closest_marker("pending")
        if pending is not None:
            wp = pending.args[0] if pending.args else "work package"
            item.add_marker(
                pytest.mark.xfail(
                    raises=NotImplementedError, strict=True, reason=f"{wp}: not built yet"
                )
            )
        for marker, var in env_gates.items():
            if item.get_closest_marker(marker) and not os.environ.get(var):
                item.add_marker(pytest.mark.skip(reason=f"set {var} to run"))
        if item.get_closest_marker("network") and os.environ.get("WARDED_NETWORK_TESTS") != "1":
            item.add_marker(pytest.mark.skip(reason="set WARDED_NETWORK_TESTS=1 to run"))


@pytest.fixture(scope="session")
def demo_config() -> LoadedConfig:
    """The validated demo project (no database access)."""
    return load_project(DEMO_DIR)


@pytest.fixture(scope="session")
def demo_data() -> Path:
    """Make sure the demo databases exist; skip when the generator is not in the repo yet."""
    shop, marketing = DEMO_DATA / "shop.sqlite", DEMO_DATA / "marketing.duckdb"
    if not (shop.exists() and marketing.exists()):
        generator = DEMO_DIR / "generate.py"
        if not generator.exists():
            pytest.skip("demo/generate.py is not integrated yet (see docs/BUILD-PLAN.md)")
        subprocess.run([sys.executable, str(generator)], cwd=DEMO_DIR, check=True)
    return DEMO_DATA


@pytest.fixture(scope="session")
def principals(demo_config: LoadedConfig) -> dict[str, Principal]:
    """Demo principals by subject, built from policies.yaml bindings."""
    out: dict[str, Principal] = {}
    for b in demo_config.policies.principals:
        attrs = {k: (tuple(v) if isinstance(v, list) else v) for k, v in b.attributes.items()}
        out[b.subject] = Principal(
            subject=b.subject,
            roles=tuple(b.roles),
            display_name=b.display_name,
            groups=tuple(b.groups),
            attributes=attrs,
            auth_method=AuthMethod.LOCAL,
        )
    return out


@pytest.fixture
def make_ctx(principals: dict[str, Principal]) -> Callable[..., CallContext]:
    """``make_ctx("ana")`` or ``make_ctx("ada", role="analyst", tool="query_sql")``."""

    def _make(subject: str, *, role: str | None = None, tool: str = "test") -> CallContext:
        p = principals[subject]
        active = role or p.default_role
        assert active is not None, f"{subject} has no roles"
        return CallContext(
            query_id=new_query_id(),
            principal=p,
            role=active,
            surface=Surface.PYTHON,
            tool=tool,
            deadline=time.monotonic() + 30.0,
        )

    return _make
