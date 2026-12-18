"""Architecture rules every work package must keep (docs/DESIGN.md section 12)."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "src" / "warded"


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{a.name}" for a in node.names)
    return names


def _modules(package: str) -> list[Path]:
    return sorted((SRC / package).rglob("*.py"))


def test_only_policy_seals_governed_queries() -> None:
    offenders = [
        p.relative_to(SRC)
        for p in SRC.rglob("*.py")
        if "warded.ir.seal_governed" in _imports(p) and p.parent.name != "policy"
    ]
    assert not offenders


@pytest.mark.parametrize("package", ["connectors"])
def test_connectors_never_parse_sql(package: str) -> None:
    for path in _modules(package):
        assert not any(i == "sqlglot" or i.startswith("sqlglot.") for i in _imports(path)), path


def test_surfaces_stay_thin() -> None:
    allowed_prefixes = (
        "warded.service",
        "warded.contracts",
        "warded.errors",
        "warded.context",
        "warded.results",
        "warded.types",
        "warded.config",
        "warded.evals",
        "warded.semantic.ossie",
        "warded.surfaces",  # the CLI starts the MCP and REST surfaces (docs/DECISIONS.md)
    )
    for path in _modules("surfaces"):
        internal = {i for i in _imports(path) if i.startswith("warded.")}
        bad = sorted(i for i in internal if not i.startswith(allowed_prefixes))
        assert not bad, f"{path.name} imports internals: {bad}"


def test_frozen_modules_import_no_implementation_packages() -> None:
    frozen = ["types.py", "errors.py", "context.py", "results.py", "contracts.py", "ir.py"]
    impl = ("warded.connectors", "warded.catalog", "warded.sql", "warded.semantic",
            "warded.policy", "warded.plan", "warded.exec", "warded.service", "warded.surfaces")  # fmt: skip
    for name in frozen:
        bad = [i for i in _imports(SRC / name) if i.startswith(impl)]
        assert not bad, f"{name} imports {bad}"
