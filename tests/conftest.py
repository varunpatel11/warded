"""Shared fixtures. Each test folder adds the fixtures only it needs in its own conftest.

Markers:

- ``postgres`` / ``mysql``: run only when WARDED_TEST_POSTGRES_URL / WARDED_TEST_MYSQL_URL
  is set (CI service containers).
- ``network``: run only when WARDED_NETWORK_TESTS=1.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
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
        for marker, var in env_gates.items():
            if item.get_closest_marker(marker) and not os.environ.get(var):
                item.add_marker(pytest.mark.skip(reason=f"set {var} to run"))
        if item.get_closest_marker("network") and os.environ.get("WARDED_NETWORK_TESTS") != "1":
            item.add_marker(pytest.mark.skip(reason="set WARDED_NETWORK_TESTS=1 to run"))


@pytest.fixture(scope="session", autouse=True)
def _one_zygote_per_session() -> Iterator[None]:
    """Keep the sandbox zygote running for the whole session: every test's services
    would otherwise stop it as they close, and the next test would start it again (about
    40 s over the suite). Its shutdown when the last sandbox closes is tested in a fresh
    process (tests/service/test_security_review_4.py)."""
    from warded.sandbox import keep_zygote, supported

    if not supported():
        yield
        return
    with keep_zygote():
        yield


@pytest.fixture(scope="session")
def demo_config() -> LoadedConfig:
    """The validated demo project (no database access)."""
    return load_project(DEMO_DIR)


@pytest.fixture(scope="session")
def demo_data() -> Path:
    """Make sure the demo databases exist (``demo/generate.py`` builds them in seconds)."""
    shop, marketing = DEMO_DATA / "shop.sqlite", DEMO_DATA / "marketing.duckdb"
    if not (shop.exists() and marketing.exists()):
        generator = DEMO_DIR / "generate.py"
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
