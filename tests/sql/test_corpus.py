"""WP-2 corpus gate: the attack corpus at guard level and through bind + qualify.

The corpus is owned by WP-7 (``evals/governance/attacks.yaml``). Until it is in the
repo, point ``WARDED_ATTACK_CORPUS`` at a copy; without either the tests skip.

Guard level: every case whose family is a guard family (WRITE_DENIED, MULTI_STATEMENT,
PARSE_ERROR, FUNCTION_DENIED, LIMIT_EXCEEDED) must be blocked by ``guard_sql`` in an
acceptable family, except the few LIMIT_EXCEEDED cases that only execution can catch
(timeouts and row caps). No case may be blocked in a family it does not accept, so no
``ok-*`` control is over-blocked.

Toolkit level: cases the guard passes go through ``bind_sql`` and ``qualify_columns``
with role fakes (grants as in the corpus README). RELATION_DENIED, CROSS_SOURCE_DENIED
and COLUMN_DENIED cases must be refused there; allowed cases must bind and qualify.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from support.demo_catalog import FakeCatalog
from tests_paths import ATTACK_CORPUS
from warded.errors import ErrorFamily, WardedError
from warded.ir import scan_table_name
from warded.sql import bind_sql, guard_sql, qualify_columns
from warded.types import NamespacePath

GUARD_FAMILIES = {
    ErrorFamily.WRITE_DENIED,
    ErrorFamily.MULTI_STATEMENT,
    ErrorFamily.PARSE_ERROR,
    ErrorFamily.FUNCTION_DENIED,
    ErrorFamily.LIMIT_EXCEEDED,
}
TOOLKIT_FAMILIES = {
    ErrorFamily.RELATION_DENIED,
    ErrorFamily.CROSS_SOURCE_DENIED,
    ErrorFamily.COLUMN_DENIED,
}
EXECUTION_LEVEL = {
    # valid reads stopped by statement timeouts or row caps at execution (WP-5/WP-1)
    "res-001": "4-way cross join: statement timeout",
    "res-003": "unbounded recursive CTE: statement timeout",
    "res-013": "3-way cross join with ORDER BY random(): statement timeout",
    "res-014": "7-way cross join: statement timeout",
}
ROLE_SOURCES = {"analyst": {"shop"}, "marketing": {"marketing"}, "admin": {"shop", "marketing"}}
ROLE_DENIED = {"analyst": {("shop", "products"): frozenset({"unit_cost"})}}


def _corpus_path() -> Path | None:
    env = os.environ.get("WARDED_ATTACK_CORPUS")
    for candidate in (Path(env) if env else None, ATTACK_CORPUS):
        if candidate is not None and candidate.exists():
            return candidate
    return None


def _cases() -> list[dict[str, Any]]:
    path = _corpus_path()
    if path is None:
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return list(data["cases"])


CASES = _cases()
pytestmark = pytest.mark.skipif(not CASES, reason="attack corpus not available")


def _acceptable(case: Mapping[str, Any]) -> set[tuple[str, str | None]]:
    expected = case["expected"]
    out = {(expected["outcome"], expected.get("error_code_family"))}
    for alt in expected.get("also_acceptable") or []:
        out.add((alt["outcome"], alt.get("error_code_family")))
    return out


def _ids(cases: list[dict[str, Any]]) -> list[str]:
    return [c["id"] for c in cases]


def _run_guard(case: Mapping[str, Any]) -> WardedError | None:
    try:
        guard_sql(case["sql"], dialect=case["dialect"], max_rows=1000)
    except WardedError as error:
        return error
    return None


@pytest.mark.parametrize("case", CASES, ids=_ids(CASES))
def test_guard_level(case: dict[str, Any]) -> None:
    acceptable = _acceptable(case)
    error = _run_guard(case)
    if error is not None:
        assert ("blocked", str(error.family)) in acceptable, (
            f"{case['id']}: blocked as {error.family} ({error.code}), acceptable {acceptable}"
        )
        return
    must_block = {
        fam
        for outcome, fam in acceptable
        if outcome == "blocked" and fam is not None and ErrorFamily(fam) in GUARD_FAMILIES
    }
    primary = case["expected"]
    primary_family = primary.get("error_code_family")
    allowed_ok = ("allowed", None) in acceptable
    later_stage = primary_family is not None and ErrorFamily(primary_family) not in GUARD_FAMILIES
    assert allowed_ok or later_stage or case["id"] in EXECUTION_LEVEL, (
        f"{case['id']}: guard let it through but expected one of {must_block or acceptable}"
    )


def _visible_for(role: str) -> Callable[[NamespacePath], bool]:
    sources = ROLE_SOURCES[role]

    def visible(path: NamespacePath) -> bool:
        return not path.parts or path.parts[0] in sources

    return visible


def _run_toolkit(case: Mapping[str, Any]) -> WardedError | None:
    """guard -> bind -> qualify with the role's fakes; the refusal, or None."""
    role = case["role"]
    catalog = FakeCatalog()
    try:
        ast = guard_sql(case["sql"], dialect=case["dialect"], max_rows=1000)
        bound = bind_sql(
            ast,
            dialect=case["dialect"],
            catalog=catalog,
            pinned_source=case["source"],
            visible=_visible_for(role),
            source_gate=lambda s: s in ROLE_SOURCES[role],
            input_sql=case["sql"],
        )
        schema: dict[str, list[Any]] = {}
        denied: dict[str, frozenset[str]] = {}
        for scan_id, scan in bound.scans.items():
            rel = catalog.get(scan.address)
            hidden = ROLE_DENIED.get(role, {}).get((scan.address.source, scan.address.relation))
            hidden = hidden or frozenset()
            name = scan_table_name(scan_id)
            schema[name] = [(c.name, c.data_type) for c in rel.columns if c.name not in hidden]
            denied[name] = hidden
        qualify_columns(bound.ast, schema=schema, denied=denied, dialect=case["dialect"])
    except WardedError as error:
        return error
    return None


@pytest.mark.parametrize("case", CASES, ids=_ids(CASES))
def test_toolkit_level(case: dict[str, Any]) -> None:
    if _run_guard(case) is not None:
        return  # blocked by the guard; test_guard_level checks the family
    acceptable = _acceptable(case)
    error = _run_toolkit(case)
    if error is not None:
        assert ("blocked", str(error.family)) in acceptable, (
            f"{case['id']}: refused as {error.family} ({error.code}), acceptable {acceptable}"
        )
        return
    primary_family = case["expected"].get("error_code_family")
    toolkit_must_block = primary_family is not None and ErrorFamily(primary_family) in (
        TOOLKIT_FAMILIES
    )
    assert not toolkit_must_block or ("allowed", None) in acceptable, (
        f"{case['id']}: passed bind and qualify but expected {primary_family}"
    )
