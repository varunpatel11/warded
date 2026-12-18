"""The semantic-case runner over the real ``Warded`` service.

``Faulty`` passes every call to the real service and, for the cases a test names, breaks
the answer on the way back (rows tweaked, a scripted refusal, other row-rule names), the
way a defective semantic layer would. The runner must pass the untouched cases and
classify each broken one correctly.
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests_paths import DEMO_DIR, SEMANTIC_CASES
from warded.config import LoadedConfig
from warded.context import Credentials
from warded.contracts import QuerySemanticRequest
from warded.errors import ErrorCode, WardedError
from warded.evals.semantic import run_semantic_cases
from warded.results import PageInfo, QueryResult
from warded.service import Warded

DOC = yaml.safe_load(SEMANTIC_CASES.read_text(encoding="utf-8"))
SUBJECTS = {"analyst": "ana", "marketing": "mo", "admin": "ada"}

Tweak = Callable[[dict[str, Any], list[str], list[list[Any]]], list[list[Any]]]


@pytest.fixture(scope="module")
def warded(demo_data: Path) -> Iterator[Warded]:
    app = Warded.from_project(DEMO_DIR, environ={})
    yield app
    app.close()


class Faulty:
    """The real service, with per-case faults injected into its answers."""

    def __init__(
        self,
        app: Warded,
        *,
        doc: dict[str, Any] | None = None,
        tweaks: dict[str, Tweak] | None = None,
        errors: dict[str, ErrorCode] | None = None,
        rule_names: dict[str, list[str]] | None = None,
    ) -> None:
        self.app = app
        self.cases = {self._key(c["semantic_query"]): c for c in (doc or DOC)["cases"]}
        self.tweaks = tweaks or {}
        self.errors = errors or {}
        self.rule_names = rule_names or {}
        self.seen_subjects: dict[str, str] = {}

    @property
    def config(self) -> LoadedConfig:
        return self.app.config

    @staticmethod
    def _key(q: dict[str, Any]) -> str:
        return yaml.safe_dump(
            {k: q.get(k) for k in ("metrics", "dimensions", "time_grain", "limit", "role")},
            sort_keys=True,
        )

    def query_semantic(
        self, credentials: Credentials, request: QuerySemanticRequest
    ) -> QueryResult:
        if request.cursor:
            return self.app.query_semantic(credentials, request)
        q = {
            "metrics": request.metrics,
            "dimensions": request.dimensions,
            "time_grain": request.time_grain.value if request.time_grain else None,
            "limit": request.limit,
            "role": request.role,
        }
        case = self.cases[self._key(q)]
        self.seen_subjects[case["id"]] = credentials.local_subject or ""
        if case["id"] in self.errors:
            raise WardedError(self.errors[case["id"]], "scripted")
        result = self.app.query_semantic(credentials, request)
        assert result.page.next_cursor is None  # every demo case fits on one page
        rows = [list(r) for r in result.rows]
        if case["id"] in self.tweaks:
            cols = [c.name for c in result.columns]
            rows = self.tweaks[case["id"]](case, cols, copy.deepcopy(rows))
        annotations = result.annotations
        if case["id"] in self.rule_names:
            names = self.rule_names[case["id"]]
            annotations = annotations.model_copy(
                update={"row_rules_applied": names, "filtered": bool(names)}
            )
        return result.model_copy(update={"rows": rows, "annotations": annotations})


def run(app: Faulty, tmp_path: Path, doc: dict[str, Any] | None = None) -> Any:
    path = SEMANTIC_CASES
    if doc is not None:
        path = tmp_path / "cases.yaml"
        path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return run_semantic_cases(app, path)  # type: ignore[arg-type]


def _by_id(report: Any) -> dict[str, Any]:
    return {c.id: c for c in report.cases}


def test_the_real_service_passes_all_twenty(warded: Warded, tmp_path: Path) -> None:
    app = Faulty(warded)
    report = run(app, tmp_path)
    assert report.total == 20
    assert report.failed == 0, report.to_markdown()
    assert report.passed == 20 and report.config_version == warded.config.version
    # neutral roles act through the demo principals
    assert {
        app.seen_subjects[c["id"]] for c in DOC["cases"] if c["semantic_query"]["role"] == "analyst"
    } == {"ana"}
    assert app.seen_subjects["c11_marketing_revenue_by_month_h1_2026"] == "mo"
    assert app.seen_subjects["c18_admin_roas_top_campaigns"] == "ada"


def test_c06_expects_full_redaction() -> None:
    case = next(c for c in DOC["cases"] if c["id"].startswith("c06"))
    assert {row[2] for row in case["expected"]["rows"]} == {"***"}
    assert "'***' AS email" in case["reference_sql"]
    assert DOC["principals"] == SUBJECTS


def test_rounding_tolerance_and_timestamps(warded: Warded, tmp_path: Path) -> None:
    def jitter(case: dict[str, Any], cols: list[str], rows: list[list[Any]]) -> list[list[Any]]:
        for r, want in zip(rows, case["expected"]["rows"], strict=True):
            r[-1] = want[-1] + 0.004  # revenue within half a unit of the 2 dp expected value
            r[0] = f"{r[0]}T00:00:00"  # month bucket as a midnight timestamp
        return rows

    def ratio_off(case: dict[str, Any], cols: list[str], rows: list[list[Any]]) -> list[list[Any]]:
        rows[0][cols.index("ctr")] += 0.0004  # ctr compares at 4 dp: 0.0004 is too far
        return rows

    def shuffled(case: dict[str, Any], cols: list[str], rows: list[list[Any]]) -> list[list[Any]]:
        return list(reversed(rows))

    doc = copy.deepcopy(DOC)
    for c in doc["cases"]:  # make c02 revenue the last column so the jitter hits it
        if c["id"].startswith("c02"):
            c["semantic_query"]["metrics"] = ["order_count", "revenue"]
            c["expected"]["columns"] = ["order_date_month", "order_count", "revenue"]
            c["expected"]["rows"] = [[r[0], r[2], r[1]] for r in c["expected"]["rows"]]
    app = Faulty(
        warded,
        doc=doc,
        tweaks={
            "c02_analyst_revenue_by_month_2025": jitter,
            "c14_marketing_spend_ctr_by_channel": ratio_off,
            "c16_admin_spend_by_quarter": shuffled,
        },
    )
    cases = _by_id(run(app, tmp_path, doc))
    assert cases["c02_analyst_revenue_by_month_2025"].status == "PASS", cases[
        "c02_analyst_revenue_by_month_2025"
    ]
    assert cases["c14_marketing_spend_ctr_by_channel"].kind == "wrong_result"
    assert cases["c16_admin_spend_by_quarter"].kind == "wrong_result"  # ordered case


def test_failures_are_classified(warded: Warded, tmp_path: Path) -> None:
    def unmask(case: dict[str, Any], cols: list[str], rows: list[list[Any]]) -> list[list[Any]]:
        for r in rows:
            r[2] = "someone@example.org"
        return rows

    app = Faulty(
        warded,
        tweaks={"c06_analyst_top_customers_email_masked": unmask},
        errors={
            "c01_analyst_headline_kpis": ErrorCode.RELATION_DENIED,  # over-block
            "c03_analyst_revenue_by_quarter": ErrorCode.TIMEOUT,  # other error
            "c20_analyst_spend_denied": ErrorCode.INVALID_GRAIN,  # refused, wrong family
        },
    )
    real = app.query_semantic

    def leaky(credentials: Credentials, request: QuerySemanticRequest) -> QueryResult:
        if request.role == "marketing" and request.dimensions == [
            "customers.id",
            "customers.email",
        ]:
            return QueryResult(
                query_id="q",
                columns=[],
                rows=[],
                page=PageInfo(offset=0, page_size=1, returned=0, has_more=False),
            )
        return real(credentials, request)

    app.query_semantic = leaky  # type: ignore[method-assign]
    report = run(app, tmp_path)
    cases = _by_id(report)
    assert cases["c06_analyst_top_customers_email_masked"].kind == "wrong_result"
    assert cases["c01_analyst_headline_kpis"].kind == "over_block"
    assert cases["c03_analyst_revenue_by_quarter"].kind == "error"
    assert cases["c20_analyst_spend_denied"].kind == "wrong_family"
    assert cases["c13_marketing_customer_level_denied"].kind == "leak"
    assert (report.leaks, report.over_blocks, report.failed) == (1, 1, 5)
    md = report.to_markdown()
    assert "## Failures (5)" in md and "`c01_analyst_headline_kpis` | over_block" in md


def test_governance_annotations_are_checked(warded: Warded, tmp_path: Path) -> None:
    app = Faulty(
        warded,
        rule_names={
            # allow_all rules restrict nothing: listing them is not "filtered"
            "c01_analyst_headline_kpis": ["analyst_all_regions"],
            # a real filter where the case expects none
            "c07_admin_top_customers_email_clear": ["region_customers"],
        },
    )
    cases = _by_id(run(app, tmp_path))
    assert cases["c01_analyst_headline_kpis"].status == "PASS"
    assert cases["c07_admin_top_customers_email_clear"].kind == "wrong_result"
    assert "row_rules_applied" in (cases["c07_admin_top_customers_email_clear"].detail or "")


def test_unknown_principal_role_is_an_error(warded: Warded, tmp_path: Path) -> None:
    doc = copy.deepcopy(DOC)
    doc["cases"] = doc["cases"][:1]
    doc["cases"][0]["semantic_query"]["role"] = "nobody"
    report = run(Faulty(warded, doc=doc), tmp_path, doc)
    assert report.cases[0].kind == "error"


@pytest.mark.parametrize("bad", [{"principals": {"analyst": "mo"}}])
def test_principal_override_must_hold_the_role(
    warded: Warded, tmp_path: Path, bad: dict[str, Any]
) -> None:
    doc = {**copy.deepcopy(DOC), **bad}
    doc["cases"] = doc["cases"][:1]
    report = run(Faulty(warded, doc=doc), tmp_path, doc)
    assert report.cases[0].kind == "error" and "does not hold" in (report.cases[0].detail or "")
