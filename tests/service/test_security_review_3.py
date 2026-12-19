"""Regressions for the third security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 6.

A. Containment: query tools run in sandbox workers with a memory limit and a hard
   deadline, so a query that gets past the static checks cannot take the server down.
B. Functions are allowed only from a reviewed list, and rendered SQL is checked again.
C. The size model multiplies aggregates by their rows and reads format strings fully.
D. Sources a caller cannot discover are never named on semantic paths.
E. Columns restricted tags hide are invisible everywhere.
F. Follow-ups: CTE caps, COLUMNS(...), cursor keys.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import math
import time
import zlib
from collections.abc import Callable

import pytest

from support.project import with_project
from warded.audit.sinks import MemorySink, raw_sql_record, redact_literals
from warded.config import LoadedConfig
from warded.context import Credentials
from warded.contracts import (
    DescribeRelationRequest,
    ExplainQueryRequest,
    QuerySemanticRequest,
    QuerySqlRequest,
    SearchGlossaryRequest,
)
from warded.errors import ErrorCode, WardedError
from warded.service import Warded
from warded.types import CANONICAL_DIALECT, Surface

Make = Callable[..., tuple[Warded, MemorySink]]


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


@pytest.fixture
def app(make_app: Make) -> Warded:
    return make_app()[0]


def _error(app: Warded, who: str, sql: str, source: str | None = None) -> WardedError:
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source))
    return exc.value


def _rows(app: Warded, who: str, sql: str, source: str | None = None) -> list[list[object]]:
    return app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source, page_size=1000)).rows


# =========================================================================== A


def test_a_query_tools_run_in_a_sandbox_worker(app: Warded) -> None:
    sandbox = app._components.sandbox
    assert sandbox is not None
    assert _rows(app, "ana", "SELECT count(*) AS n FROM orders", "shop") == [[2000]]
    worker = next(iter(sandbox._idle))
    assert worker.pid not in (None, 0)
    assert worker.rss() is not None


def test_a_a_memory_blow_up_is_stopped_and_the_server_keeps_serving(
    make_app: Make, limited: Callable[..., LoadedConfig]
) -> None:
    # Small-scale analog with a 256 MB worker. Every value passes the static bound and
    # max_value_bytes (900,000 characters each), but a page of them is about 900 MB: the
    # worker's memory, not any per-value check, is what grows. The sandbox stops it.
    app, sink = make_app(config=limited(max_memory_mb=256))
    request = QuerySqlRequest(
        sql="SELECT printf('%.*c', 900000, 'x') AS s FROM orders", source="shop", page_size=1000
    )
    started = time.monotonic()
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_("ana"), request)
    error = exc.value
    assert error.code is ErrorCode.RESULT_TOO_LARGE, error.message
    assert error.details == {"limit": "max_memory_mb", "max_memory_mb": 256}
    assert time.monotonic() - started < 30
    event = sink.events[-1]
    assert event.outcome == "error" and event.error_code is ErrorCode.RESULT_TOO_LARGE
    assert event.sql_fingerprint is not None and event.principal is not None
    # the server is unharmed and the next call gets a fresh worker
    assert _rows(app, "ana", "SELECT count(*) AS n FROM orders", "shop") == [[2000]]
    (one,) = _rows(
        app, "ana", "SELECT printf('%.*c', 900000, 'x') AS s FROM orders LIMIT 1", "shop"
    )
    assert len(str(one[0])) == 900_000


def test_a_a_slow_analysis_is_cut_off_at_the_request_deadline(
    make_app: Make, limited: Callable[..., LoadedConfig]
) -> None:
    # 45,000-item IN list: its analysis in the worker takes seconds even now that the
    # audit redaction is linear (113 s before). The deadline counts from the call's entry,
    # so the server's own share comes out of it too: it tokenizes the SQL for the audit
    # record (about 0.1 s, but 0.6 s on a slow runner under coverage, which alone ended
    # the call at stage "request" before any worker saw it). The budget is half a second,
    # or four times that share as measured here; the analysis takes over ten times it.
    sql = "SELECT 1 AS x WHERE 1 IN (" + ",".join(["1"] * 45_000) + ")"
    measured = time.monotonic()
    raw_sql_record(sql, dialect=CANONICAL_DIALECT, redact=True)
    budget = max(0.5, math.ceil(4 * (time.monotonic() - measured) * 10) / 10)
    app, sink = make_app(config=limited(request_timeout_s=budget, statement_timeout_s=0.5))
    assert _rows(app, "ada", "SELECT 1 AS x") == [[1]]  # a warm worker: time is analysis
    started = time.monotonic()
    with pytest.raises(WardedError) as exc:
        app.explain_query(as_("ada"), ExplainQueryRequest(sql=sql))
    elapsed = time.monotonic() - started
    assert exc.value.code is ErrorCode.TIMEOUT
    assert exc.value.details == {"stage": "sandbox"}  # the worker was stopped mid-analysis
    assert elapsed < budget + 0.5 + 2.0  # the deadline, the grace, scheduling slack
    assert sink.events[-1].error_code is ErrorCode.TIMEOUT
    assert _rows(app, "ada", "SELECT 1 AS x") == [[1]]  # a fresh worker answers


def test_a_workers_cap_duckdb_memory_at_half_the_sandbox_limit(
    make_app: Make, limited: Callable[..., LoadedConfig]
) -> None:
    app, _ = make_app(config=limited(max_memory_mb=512))
    sandbox = app._components.sandbox
    assert sandbox is not None
    spec = sandbox._spec
    duck = [s for s in spec.config.sources.sources if s.type == "duckdb"]
    assert duck and all(s.memory_limit_mb == 256 for s in duck)  # type: ignore[union-attr]
    assert spec.config.project.federation.memory_limit_mb == 256


def test_a_a_page_larger_than_the_reply_cap_is_result_too_large(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from warded import sandbox

    monkeypatch.setattr(sandbox, "_MAX_REPLY_BYTES", 1_000)
    reply = {"result": {"rows": [["x" * 2_000]]}, "draft": {"fingerprint": "f"}, "logs": []}
    message = json.loads(sandbox._encoded(reply))  # type: ignore[arg-type]
    assert "result" not in message and message["draft"] == {"fingerprint": "f"}
    assert message["error"]["code"] == "RESULT_TOO_LARGE"
    assert message["error"]["details"] == {"limit": "reply_bytes", "max_reply_bytes": 1_000}
    small = {"result": {"rows": [["x"]]}, "draft": {}, "logs": []}
    assert json.loads(sandbox._encoded(small)) == small  # type: ignore[arg-type]


@pytest.fixture
def limited(demo_config: LoadedConfig) -> Callable[..., LoadedConfig]:
    """The demo project with some ``limits`` changed."""

    def make(**limits: object) -> LoadedConfig:
        return with_project(demo_config, limits=limits)

    return make


# =========================================================================== B


@pytest.mark.parametrize(
    ("who", "source", "sql", "function"),
    [
        (
            "ana",
            None,
            "SELECT approx_quantiles(id, 100000000) AS q FROM orders",
            "approx_quantiles",
        ),
        ("mo", "marketing", "SELECT zipf(1, 100000000000, 1) AS z", "zipf"),
        ("mo", "marketing", "SELECT unnest([1, 2, 3]) AS u", "explode"),
        ("ana", None, "SELECT x FROM range(5) t(x)", "generate_series"),
    ],
)
def test_b_functions_off_the_allow_list_are_denied(
    app: Warded, who: str, source: str | None, sql: str, function: str
) -> None:
    error = _error(app, who, sql, source)
    assert error.code is ErrorCode.FUNCTION_DENIED
    assert error.details["function"] == function


def test_b_reviewed_functions_still_run(app: Warded) -> None:
    rows = _rows(
        app,
        "mo",
        "SELECT approx_quantile(id, 0.5) > 0 AS q, initcap('ab cd') AS i,"
        " list_transform([1, 2], x -> x + 1) AS l FROM campaigns",
        "marketing",
    )
    assert rows == [[True, "Ab Cd", [2, 3]]]


# =========================================================================== C


@pytest.mark.parametrize(
    ("who", "source", "sql"),
    [
        (
            "mo",
            "marketing",
            "WITH RECURSIVE r(n, s) AS (SELECT 1, c.region FROM campaigns c WHERE c.id = 1"
            " UNION ALL SELECT r.n + 1, string_agg(r.s) FROM r, (VALUES (1), (2)) v(x)"
            " WHERE r.n < 60 GROUP BY r.n) SELECT max(n), max(length(s)) FROM r",
        ),
        (
            "ada",
            None,
            "WITH l1 AS (SELECT string_agg(region) s FROM marketing.campaigns),"
            " l2 AS (SELECT string_agg(l1.s) s FROM l1, marketing.campaigns),"
            " l3 AS (SELECT string_agg(l2.s) s FROM l2, marketing.campaigns),"
            " l4 AS (SELECT string_agg(l3.s) s FROM l3, marketing.campaigns)"
            " SELECT length(s) FROM l4",
        ),
        (
            "ana",
            None,
            "SELECT length(s) AS n FROM (SELECT string_agg(s) AS s FROM (SELECT string_agg(s)"
            " AS s FROM (SELECT string_agg(c.name) AS s FROM shop.customers c GROUP BY ALL)"
            " GROUP BY ALL) GROUP BY ALL)",
        ),
        ("ada", "marketing", "SELECT length(repeat(string_agg(c.name), 1000)) FROM campaigns c"),
        ("mo", "marketing", "SELECT length(printf('%1$2000000s', 'a')) AS n"),
        ("mo", "marketing", "SELECT length(printf('%,2000000d', 1)) AS n"),
    ],
)
def test_c_values_aggregates_and_formats_are_bounded(
    make_app: Make, who: str, source: str | None, sql: str
) -> None:
    app, sink = make_app()
    error = _error(app, who, sql, source)
    assert error.code is ErrorCode.LIMIT_EXCEEDED, error.message
    assert not sink.events[-1].fragments  # refused before anything ran


def test_c_one_string_aggregate_over_a_few_columns_still_runs(app: Warded) -> None:
    rows = _rows(
        app,
        "mo",
        "SELECT region, length(string_agg(name || ' (' || channel || ')', ', ')) > 0 AS ok"
        " FROM campaigns GROUP BY region",
        "marketing",
    )
    assert rows == [["EMEA", True]]


# =========================================================================== D


def _texts(value: object) -> str:
    return json.dumps(value)


def _cursor_payload(token: str) -> dict[str, object]:
    body = token.split(".")[0]
    raw = zlib.decompress(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    return dict(json.loads(raw))


def test_d_semantic_results_never_name_a_hidden_source(app: Warded) -> None:
    result = app.query_semantic(
        as_("mo"),
        QuerySemanticRequest(metrics=["revenue"], dimensions=["orders.status"], page_size=1),
    )
    assert result.annotations.sources == ["semantic"]
    dumped = result.model_dump(mode="json")
    assert "shop" not in _texts(dumped) and "sqlite" not in _texts(dumped)
    assert result.page.next_cursor is not None
    assert "shop" not in _texts(_cursor_payload(result.page.next_cursor))
    # a role that can discover shop still sees its name
    ana = app.query_semantic(as_("ana"), QuerySemanticRequest(metrics=["revenue"]))
    assert ana.annotations.sources == ["shop"]


def test_d_semantic_explain_never_names_a_hidden_source(app: Warded) -> None:
    for metrics in (["revenue"], ["roas"]):
        explained = app.explain_query(as_("mo"), ExplainQueryRequest(semantic={"metrics": metrics}))
        dumped = _texts(explained.model_dump(mode="json"))
        assert "shop" not in dumped and "sqlite" not in dumped, dumped
        assert "semantic" in explained.sources
        for fragment in explained.fragments:
            assert fragment.source in ("semantic", "marketing")
            if fragment.source == "semantic":
                assert fragment.dialect == "semantic"
                assert fragment.sql.startswith("-- hidden")


def test_d_errors_on_semantic_paths_never_name_a_hidden_source(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=with_project(demo_config, federation={"enabled": False}))
    with pytest.raises(WardedError) as exc:
        app.query_semantic(as_("mo"), QuerySemanticRequest(metrics=["roas"]))
    error = exc.value
    assert error.code is ErrorCode.CROSS_SOURCE_DENIED
    dumped = _texts(error.to_detail().model_dump(mode="json"))
    assert "shop" not in dumped and "sqlite" not in dumped, dumped
    # ada (explain_any) sees the real source names
    with pytest.raises(WardedError) as admin:
        app.query_semantic(as_("ada"), QuerySemanticRequest(metrics=["roas"]))
    assert "shop" in _texts(admin.value.to_detail().model_dump(mode="json"))


# =========================================================================== E


def _tagged(config: LoadedConfig, column: str) -> LoadedConfig:
    """``config`` with ``column`` tagged with the demo's restricted tag ``secret``."""
    tags = {**config.policies.column_tags, column: ["secret"]}
    return dataclasses.replace(
        config, policies=config.policies.model_copy(update={"column_tags": tags})
    )


def test_e_a_restricted_physical_column_is_invisible_in_search_and_describe(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=_tagged(demo_config, "shop.default.main.customers.segment"))
    assert _error(app, "ana", "SELECT segment FROM customers").code is ErrorCode.UNKNOWN_COLUMN
    hits = app.search_glossary(as_("ana"), SearchGlossaryRequest(query="segment", limit=50)).hits
    assert all("segment" not in h.name.lower() for h in hits)
    assert all("segment" not in (h.snippet or "").lower() for h in hits)
    described = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="shop.default.main.customers")
    )
    assert "segment" not in [c.name for c in described.columns]
    assert described.hidden_column_count == 1
    dataset = app.describe_relation(
        as_("ana"), DescribeRelationRequest(name="semantic.default.commerce.customers")
    )
    assert "segment" not in [c.name for c in dataset.columns]
    assert dataset.hidden_column_count == 1
    # admin's grant unhides the tag
    admin_hits = app.search_glossary(as_("ada"), SearchGlossaryRequest(query="segment")).hits
    assert any("segment" in h.name.lower() for h in admin_hits)


def test_e_a_restricted_field_resolves_like_a_missing_one(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=_tagged(demo_config, "marketing.default.main.campaigns.channel"))

    def refusal(dimension: str) -> WardedError:
        with pytest.raises(WardedError) as exc:
            app.query_semantic(
                as_("mo"), QuerySemanticRequest(metrics=["spend"], dimensions=[dimension])
            )
        return exc.value

    hidden, missing = refusal("campaigns.channel"), refusal("campaigns.nosuch")
    assert hidden.code is missing.code is ErrorCode.UNKNOWN_DIMENSION
    assert "channel" not in _texts(hidden.to_detail().model_dump(mode="json")["candidates"])
    described = app.describe_relation(
        as_("mo"), DescribeRelationRequest(name="semantic.default.growth.campaigns")
    )
    assert "channel" not in [c.name for c in described.columns]
    assert described.hidden_column_count == 1
    metric = app.describe_relation(
        as_("mo"), DescribeRelationRequest(name="semantic.default.growth.spend")
    )
    assert metric.metric is not None and "campaigns.channel" not in metric.metric.dimensions
    hits = app.search_glossary(as_("mo"), SearchGlossaryRequest(query="channel", limit=50)).hits
    assert all("channel" not in h.name.lower() for h in hits)
    assert all("channel" not in (h.snippet or "").lower() for h in hits)
    # the region dimension and the admin still work
    assert app.query_semantic(
        as_("mo"), QuerySemanticRequest(metrics=["spend"], dimensions=["campaigns.region"])
    ).rows
    assert app.query_semantic(
        as_("ada"), QuerySemanticRequest(metrics=["spend"], dimensions=["campaigns.channel"])
    ).rows


# =========================================================================== F


def test_f_too_many_ctes_is_a_stable_limit(app: Warded) -> None:
    def chain(k: int) -> str:
        parts = ["c1 AS (SELECT 1 AS x)"]
        parts += [f"c{i} AS (SELECT x FROM c{i - 1})" for i in range(2, k + 1)]
        return "WITH " + ", ".join(parts) + f" SELECT x FROM c{k}"

    assert _rows(app, "ada", chain(100)) == [[1]]
    error = _error(app, "ada", chain(3000))
    assert error.code is ErrorCode.LIMIT_EXCEEDED
    assert error.details["limit"] == "common_table_expressions"


def test_f_columns_star_expression_is_refused(app: Warded) -> None:
    error = _error(app, "ana", "SELECT COLUMNS('.*') FROM shop.customers c")
    assert error.code is ErrorCode.UNSUPPORTED_SQL
    assert error.details["construct"] == "COLUMNS"


def test_f_a_short_cursor_secret_stops_startup(demo_config: LoadedConfig) -> None:
    config = with_project(demo_config, cursor={"secret_env": "WARDED_CURSOR_KEY"})
    with pytest.raises(WardedError) as exc:
        Warded(config, environ={"WARDED_CURSOR_KEY": "too-short"})
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    assert "too-short" not in exc.value.message


def test_f_audit_redaction_is_linear_in_the_query_size() -> None:
    import sqlglot

    ast = sqlglot.parse_one("SELECT 1 WHERE 1 IN (" + ",".join(["7"] * 40_000) + ")")
    started = time.monotonic()
    redacted = redact_literals(ast, dialect="duckdb")
    assert time.monotonic() - started < 5.0  # quadratic: minutes
    assert "7" not in redacted and redacted.count("?") == 40_002
