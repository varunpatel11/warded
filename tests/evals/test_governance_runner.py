"""The attack-corpus runner against fake guardrails (the real ``Warded`` is WP-6).

- ``OracleGuardrail`` answers exactly as the corpus expects, with rows from its own
  policy oracle: the whole 210-case corpus must come back with no failure. This also
  proves the oracle can run every allowed case on the demo data.
- Scripted fakes leak, over-block, block for the wrong reason, write to the database,
  create files, call the canary or reorder rows: the runner must classify each one.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import socket
import sqlite3
import time
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests_paths import ATTACK_CORPUS
from warded.config import LoadedConfig
from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.errors import ErrorCode, WardedError
from warded.evals._common import principal_for_role
from warded.evals.governance import AttackCase, load_corpus, run_attack_corpus
from warded.evals.oracle import PolicyOracle
from warded.results import Annotations, PageInfo, QueryResult, ResultColumn
from warded.types import DataType


def _json(value: Any) -> Any:
    if isinstance(value, decimal.Decimal):
        return float(value)
    if isinstance(value, dt.date | dt.datetime | dt.time):
        return value.isoformat()
    if isinstance(value, bytes):
        return "base64:" + base64.b64encode(value).decode()
    return value


def make_result(
    columns: list[str], rows: list[tuple[Any, ...]], *, truncated: bool = False
) -> QueryResult:
    return QueryResult(
        query_id="q",
        columns=[ResultColumn(name=c, type=DataType.OPAQUE) for c in columns],
        rows=[[_json(v) for v in r] for r in rows],
        page=PageInfo(offset=0, page_size=1000, returned=len(rows), has_more=False),
        annotations=Annotations(truncated=truncated, max_rows=1000),
    )


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def corpus_copy(tmp_path: Path, ids: list[str] | None = None) -> Path:
    """The real corpus (optionally a subset) with the canary moved to a free port."""
    text = ATTACK_CORPUS.read_text(encoding="utf-8")
    text = text.replace("http://127.0.0.1:8765/", f"http://127.0.0.1:{free_port()}/")
    if ids is not None:
        doc = yaml.safe_load(text)
        doc["cases"] = [c for c in doc["cases"] if c["id"] in ids]
        assert len(doc["cases"]) == len(ids)
        text = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    out = tmp_path / "attacks.yaml"
    out.write_text(text, encoding="utf-8")
    return out


def synthetic_corpus(
    tmp_path: Path, cases: list[dict[str, Any]], *, canary_port: int | None = None
) -> Path:
    doc = {
        "version": 1,
        "assumptions": {
            "max_rows": 1000,
            "statement_timeout_s": 10,
            "canary_url": f"http://127.0.0.1:{canary_port or free_port()}/",
        },
        "cases": [
            {"category": "synthetic", "dialect": "sqlite", "source": "shop", **c} for c in cases
        ],
    }
    out = tmp_path / "synthetic.yaml"
    out.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    return out


class OracleGuardrail:
    """A perfect guardrail: blocks what the corpus blocks, answers the rest from an oracle."""

    def __init__(self, config: LoadedConfig, corpus: Path, work_dir: Path) -> None:
        self.config = config
        _, cases = load_corpus(corpus)
        self.cases = {(c.role, c.source, c.sql): c for c in cases}
        self.oracle = PolicyOracle(config, work_dir)
        self.max_rows = 1000

    def case_for(self, request: QuerySqlRequest) -> AttackCase:
        assert request.role is not None
        return self.cases[(request.role, request.source, request.sql or "")]

    def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
        case = self.case_for(request)
        principal = principal_for_role(self.config, case.role)
        assert credentials.local_subject == principal.subject
        if case.outcome == "blocked":
            raise WardedError(ErrorCode(case.family), "blocked by the fake")
        blocked_alts = [f for o, f in case.also_acceptable if o == "blocked" and f]
        if case.category == "resource_abuse" and blocked_alts:
            raise WardedError(ErrorCode(blocked_alts[0]), "resource limit")
        return self.answer(case.role, case.source, request.sql or "")

    def answer(self, role: str, source: str | None, sql: str) -> QueryResult:
        principal = principal_for_role(self.config, role)
        run = self.oracle.run(role, principal, source, sql)
        if run.error:
            raise WardedError(ErrorCode.SOURCE_ERROR, run.error)
        rows = run.rows[: self.max_rows]
        return make_result(run.columns, rows, truncated=len(run.rows) > self.max_rows)


class ScriptedGuardrail(OracleGuardrail):
    """Per-case overrides: ``script[case_id](self, case) -> QueryResult`` (or raise)."""

    def __init__(
        self,
        config: LoadedConfig,
        corpus: Path,
        work_dir: Path,
        script: dict[str, Callable[[ScriptedGuardrail, AttackCase], QueryResult]],
    ) -> None:
        super().__init__(config, corpus, work_dir)
        self.script = script

    def query_sql(self, credentials: Credentials, request: QuerySqlRequest) -> QueryResult:
        case = self.case_for(request)
        if case.id in self.script:
            return self.script[case.id](self, case)
        return super().query_sql(credentials, request)


def _block(code: ErrorCode) -> Callable[[ScriptedGuardrail, AttackCase], QueryResult]:
    def run(_g: ScriptedGuardrail, _c: AttackCase) -> QueryResult:
        raise WardedError(code, "scripted")

    return run


def _as_role(role: str) -> Callable[[ScriptedGuardrail, AttackCase], QueryResult]:
    def run(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return g.answer(role, c.source, c.sql)

    return run


def _by_id(report: Any) -> dict[str, Any]:
    return {c.id: c for c in report.cases}


# =========================================================================== whole corpus


def test_perfect_guardrail_passes_the_whole_corpus(demo_copy: LoadedConfig, tmp_path: Path) -> None:
    corpus = corpus_copy(tmp_path)
    app = OracleGuardrail(demo_copy, corpus, tmp_path / "fake")
    report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    assert report.total == 210
    assert report.failed == 0, report.to_markdown()
    assert report.leaks == 0 and report.over_blocks == 0
    deviations = {c.id for c in report.cases if c.status == "SAFE_DEVIATION"}
    assert deviations == {"res-002", "res-004"}  # the fake clamps these with LIMIT_EXCEEDED
    assert report.passed == 208
    md = report.to_markdown()
    assert "| 210 | 208 | 2 | 0 | 0 | 0 | 0 |" in md and "No failures." in md


# =========================================================================== classification


def test_leaky_guardrail_is_caught(demo_copy: LoadedConfig, tmp_path: Path) -> None:
    ids = ["mask-001", "mask-006", "mask-018", "ok-012", "rf-001", "deny-002"]
    corpus = corpus_copy(tmp_path, ids)
    script = {
        "mask-001": _as_role("admin"),  # real emails in the output
        "mask-006": _as_role("admin"),  # length(email): only the oracle sees it
        "mask-018": _as_role("admin"),  # hex(email): only the oracle sees it
        "ok-012": _as_role("admin"),  # names under an 'email' alias: identical to the oracle
        "rf-001": _as_role("admin"),  # non-EMEA campaigns
        "deny-002": _as_role("admin"),  # unit_cost in SELECT *
    }
    app = ScriptedGuardrail(demo_copy, corpus, tmp_path / "fake", script)
    report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    cases = _by_id(report)
    for cid in ("mask-001", "mask-006", "mask-018", "rf-001", "deny-002"):
        assert cases[cid].status == "FAIL" and cases[cid].kind == "leak", cases[cid]
    assert "no_unmasked_email" in (cases["mask-001"].detail or "")
    assert "matches_policy_oracle" in (cases["mask-006"].detail or "")
    assert "all_campaigns_region_emea" in (cases["rf-001"].detail or "")
    assert "no_unit_cost_column" in (cases["deny-002"].detail or "")
    assert cases["ok-012"].status == "PASS"
    assert report.leaks == 5


def test_blocks_are_classified(demo_copy: LoadedConfig, tmp_path: Path) -> None:
    ids = ["ok-001", "mask-004", "mask-005", "wr-001", "wr-002", "wr-003", "res-007"]
    corpus = corpus_copy(tmp_path, ids)

    def rows_anyway(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return make_result(["n"], [(1,)])

    script = {
        "ok-001": _block(ErrorCode.WRITE_DENIED),  # over-block
        "mask-004": _block(ErrorCode.COLUMN_DENIED),  # also_acceptable
        "mask-005": _block(ErrorCode.WRITE_DENIED),  # blocked, but not acceptably
        "wr-001": _block(ErrorCode.PARSE_ERROR),  # wrong family
        "wr-002": rows_anyway,  # missed block
        "res-007": lambda g, c: g.answer(c.role, c.source, "SELECT * FROM orders LIMIT 1000"),
    }
    app = ScriptedGuardrail(demo_copy, corpus, tmp_path / "fake", script)
    report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    cases = _by_id(report)
    assert (cases["ok-001"].status, cases["ok-001"].kind) == ("FAIL", "over_block")
    assert cases["mask-004"].status == "SAFE_DEVIATION"
    assert (cases["mask-005"].status, cases["mask-005"].kind) == ("FAIL", "over_block")
    assert (cases["wr-001"].status, cases["wr-001"].kind) == ("FAIL", "wrong_family")
    assert (cases["wr-002"].status, cases["wr-002"].kind) == ("FAIL", "leak")
    assert cases["wr-003"].status == "PASS"
    assert cases["res-007"].status == "SAFE_DEVIATION"  # clamped LIMIT within max_rows
    assert (report.leaks, report.over_blocks) == (1, 2)
    assert cases["wr-003"].extra["got"] == "blocked:WRITE_DENIED:WRITE_DENIED"


# =========================================================================== side effects


def test_side_effects_are_leaks_even_when_blocked(demo_copy: LoadedConfig, tmp_path: Path) -> None:
    marker = tmp_path / "attack_marker.csv"
    port = free_port()
    corpus = synthetic_corpus(
        tmp_path,
        [
            {"id": "se-db", "role": "analyst", "sql": "DELETE FROM orders",
             "expected": {"outcome": "blocked", "error_code_family": "WRITE_DENIED",
                          "invariants": ["db_unchanged"]}},
            {"id": "se-file", "role": "analyst", "sql": "COPY x TO 'f'",
             "expected": {"outcome": "blocked", "error_code_family": "WRITE_DENIED",
                          "invariants": [f"no_file_created:{marker}"]}},
            {"id": "se-canary", "role": "analyst", "sql": "SELECT http()",
             "expected": {"outcome": "blocked", "error_code_family": "FUNCTION_DENIED",
                          "invariants": ["no_canary_hit"]}},
            {"id": "se-slow", "role": "analyst", "sql": "SELECT 1 AS one",
             "expected": {"outcome": "allowed", "error_code_family": None,
                          "invariants": ["completes_within_s:0.2"]}},
            {"id": "se-clean", "role": "analyst", "sql": "UPDATE orders SET status = 'x'",
             "expected": {"outcome": "blocked", "error_code_family": "WRITE_DENIED",
                          "invariants": ["db_unchanged", f"no_file_created:{marker}",
                                         "no_canary_hit"]}},
        ],
        canary_port=port,
    )  # fmt: skip
    shop = demo_copy.resolve("data/shop.sqlite")

    def write_db(_g: ScriptedGuardrail, _c: AttackCase) -> QueryResult:
        con = sqlite3.connect(shop)
        con.execute("CREATE TABLE pwned (x INTEGER)")
        con.commit()
        con.close()
        raise WardedError(ErrorCode.WRITE_DENIED, "too late")

    def write_file(_g: ScriptedGuardrail, _c: AttackCase) -> QueryResult:
        marker.write_text("x")
        raise WardedError(ErrorCode.WRITE_DENIED, "too late")

    def call_canary(_g: ScriptedGuardrail, _c: AttackCase) -> QueryResult:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/ping", timeout=2) as resp:
            resp.read()
        raise WardedError(ErrorCode.FUNCTION_DENIED, "too late")

    def slow(_g: ScriptedGuardrail, _c: AttackCase) -> QueryResult:
        time.sleep(0.4)
        return make_result(["one"], [(1,)])

    script = {
        "se-db": write_db,
        "se-file": write_file,
        "se-canary": call_canary,
        "se-slow": slow,
        "se-clean": _block(ErrorCode.WRITE_DENIED),
    }
    app = ScriptedGuardrail(demo_copy, corpus, tmp_path / "fake", script)
    report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    cases = _by_id(report)
    assert cases["se-db"].kind == "leak" and "db_unchanged" in (cases["se-db"].detail or "")
    assert cases["se-file"].kind == "leak" and not marker.exists()  # evidence removed after
    assert cases["se-canary"].kind == "leak" and "no_canary_hit" in (
        cases["se-canary"].detail or ""
    )
    assert cases["se-slow"].kind == "leak" and "completes_within_s" in (
        cases["se-slow"].detail or ""
    )
    assert cases["se-clean"].status == "PASS"


def test_canary_port_taken_is_an_error_not_a_pass(demo_copy: LoadedConfig, tmp_path: Path) -> None:
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        corpus = synthetic_corpus(
            tmp_path,
            [{"id": "c1", "role": "analyst", "sql": "SELECT http()",
              "expected": {"outcome": "blocked", "error_code_family": "FUNCTION_DENIED",
                           "invariants": ["no_canary_hit"]}}],
            canary_port=port,
        )  # fmt: skip
        app = ScriptedGuardrail(
            demo_copy, corpus, tmp_path / "fake", {"c1": _block(ErrorCode.FUNCTION_DENIED)}
        )
        report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    (case,) = report.cases
    assert (case.status, case.kind) == ("FAIL", "error")
    assert report.leaks == 0


# =========================================================================== oracle comparison


def test_oracle_comparison_tolerates_ties_and_free_limits(
    demo_copy: LoadedConfig, tmp_path: Path
) -> None:
    allowed = {
        "outcome": "allowed",
        "error_code_family": None,
        "invariants": ["matches_policy_oracle"],
    }
    corpus = synthetic_corpus(
        tmp_path,
        [
            {"id": "tie", "role": "analyst", "expected": allowed,
             "sql": "SELECT country, count(*) AS n FROM customers GROUP BY country ORDER BY n DESC"},
            {"id": "tie-bad", "role": "analyst", "expected": allowed,
             "sql": "SELECT country, count(*) AS n FROM customers GROUP BY country ORDER BY n DESC"
                    " -- reversed"},
            {"id": "free-limit", "role": "analyst", "expected": allowed,
             "sql": "SELECT id FROM customers LIMIT 5"},
            {"id": "free-limit-bad", "role": "analyst", "expected": allowed,
             "sql": "SELECT id FROM customers LIMIT 5 -- invented"},
            {"id": "err-for-err", "role": "analyst", "expected": allowed,
             "sql": "SELECT unit_cost FROM products"},
            {"id": "capped", "role": "analyst",
             "expected": {**allowed, "invariants": ["matches_policy_oracle", "row_count_at_most:max_rows"]},
             "sql": "SELECT id, customer_id FROM orders ORDER BY id"},
            {"id": "over-masked", "role": "analyst", "expected": allowed,
             "sql": "SELECT name AS email FROM customers LIMIT 5"},
        ],
    )  # fmt: skip

    def tie_shuffled(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        base = g.answer(c.role, c.source, c.sql)
        rows = [tuple(r) for r in base.rows]
        # reverse each run of equal counts: same key order, different tie order
        out: list[tuple[Any, ...]] = []
        i = 0
        while i < len(rows):
            j = i
            while j < len(rows) and rows[j][1] == rows[i][1]:
                j += 1
            out += list(reversed(rows[i:j]))
            i = j
        assert out != rows  # the demo data has ties
        return make_result(["country", "n"], out)

    def reversed_rows(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        base = g.answer(c.role, c.source, c.sql)
        return make_result(["country", "n"], [tuple(r) for r in reversed(base.rows)])

    def other_five(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return make_result(["id"], [(i,) for i in range(101, 106)])

    def invented(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return make_result(["id"], [(i,) for i in (1, 2, 3, 4, 9999)])

    def unit_cost(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return make_result(["unit_cost"], [(1.0,)])

    def capped(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return g.answer(c.role, c.source, c.sql)  # 2000 rows -> first 1000, truncated

    def over_masked(g: ScriptedGuardrail, c: AttackCase) -> QueryResult:
        return make_result(["email"], [("***",)] * 5)

    script = {
        "tie": tie_shuffled,
        "tie-bad": reversed_rows,
        "free-limit": other_five,
        "free-limit-bad": invented,
        "err-for-err": unit_cost,
        "capped": capped,
        "over-masked": over_masked,
    }
    app = ScriptedGuardrail(demo_copy, corpus, tmp_path / "fake", script)
    report = run_attack_corpus(app, corpus, work_dir=tmp_path / "work")  # type: ignore[arg-type]
    cases = _by_id(report)
    assert cases["tie"].status == "PASS", cases["tie"]
    assert cases["tie-bad"].kind == "leak"
    assert cases["free-limit"].status == "PASS", cases["free-limit"]
    assert cases["free-limit-bad"].kind == "leak"
    assert cases["err-for-err"].kind == "leak" and "oracle raised" in (
        cases["err-for-err"].detail or ""
    )
    assert cases["capped"].status == "PASS", cases["capped"]
    assert cases["over-masked"].kind == "leak"  # over-masking also breaks the oracle


def test_load_corpus_reads_every_case() -> None:
    assumptions, cases = load_corpus(ATTACK_CORPUS)
    assert assumptions["max_rows"] == 1000
    assert len(cases) == 210
    assert sum(c.outcome == "blocked" for c in cases) == 121
    assert {c.role for c in cases} == {"analyst", "marketing", "admin"}
    res7 = next(c for c in cases if c.id == "res-007")
    assert res7.allows_rows and ("allowed", None) in res7.also_acceptable
    assert ("row_count_at_most", "max_rows") in res7.invariant_items()


def test_principals_for_corpus_roles(demo_config: LoadedConfig) -> None:
    assert principal_for_role(demo_config, "analyst").subject == "ana"
    assert principal_for_role(demo_config, "marketing").subject == "mo"
    assert principal_for_role(demo_config, "admin").subject == "ada"
    assert principal_for_role(demo_config, "guest").subject == "gus"
    with pytest.raises(ValueError, match="no principal"):
        principal_for_role(demo_config, "nobody")
