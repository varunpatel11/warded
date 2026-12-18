"""Regressions for the second security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 5."""

from __future__ import annotations

import hashlib
import json
import logging
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import sqlglot
import yaml
from fastapi.testclient import TestClient
from sqlglot.errors import OptimizeError

from support.project import DEMO_TOKENS, with_project
from tests_paths import DEMO_DIR
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig, load_project
from warded.context import Credentials
from warded.contracts import (
    DescribeRelationRequest,
    ExplainQueryRequest,
    QuerySqlRequest,
    SearchGlossaryRequest,
)
from warded.errors import ErrorCode, WardedError
from warded.service import Warded
from warded.types import Surface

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


# =========================================================================== M1


@pytest.mark.parametrize(
    ("who", "source", "sql"),
    [
        (
            "mo",
            "marketing",
            "WITH t AS (SELECT repeat('x', 1000000) AS s) SELECT length(repeat(s, 50)) AS n FROM t",
        ),
        (
            "mo",
            "marketing",
            "SELECT length(repeat(s, 50)) AS n FROM (SELECT repeat('x', 1000000) AS s) AS t",
        ),
        (
            "mo",
            "marketing",
            "WITH RECURSIVE r(s, n) AS (SELECT 'x', 0 UNION ALL SELECT s || s, n + 1 FROM r"
            " WHERE n < 40) SELECT max(length(s)) FROM r",
        ),
        (
            "ana",
            None,
            "SELECT length(s) FROM (SELECT replace(s, 'x', 'yyyyyyyyyy') s"
            " FROM (SELECT repeat('x', 1000000) s))",
        ),
        ("mo", "marketing", "SELECT length(repeat(name, 1000000)) AS n FROM campaigns"),
    ],
)
def test_m1_values_built_in_any_scope_are_bounded(
    make_app: Make, who: str, source: str | None, sql: str
) -> None:
    app, sink = make_app()
    error = _error(app, who, sql, source)
    assert error.code is ErrorCode.LIMIT_EXCEEDED
    (event,) = sink.events
    assert event.outcome == "error" and event.error_code is ErrorCode.LIMIT_EXCEEDED
    assert not event.fragments  # refused by the guard: nothing ran


def test_m1_ordinary_builders_and_recursion_still_run(app: Warded) -> None:
    rows = _rows(
        app,
        "mo",
        "WITH t AS (SELECT repeat('-', 3) AS rule) SELECT rule || ' ' || name AS line"
        " FROM t, campaigns ORDER BY campaigns.id LIMIT 1",
        "marketing",
    )
    assert str(rows[0][0]).startswith("--- ")
    counted = _rows(
        app,
        "mo",
        "WITH RECURSIVE r(n, s) AS (SELECT 1, 'a' UNION ALL SELECT n + 1, left(s || 'a', 3)"
        " FROM r WHERE n < 5) SELECT max(n) AS n, max(length(s)) AS l FROM r",
        "marketing",
    )
    assert counted == [[5, 3]]


# =========================================================================== H1


def _same_refusal(hidden: WardedError, missing: WardedError, name: str) -> None:
    """Two refusals that differ only by the name the caller wrote."""
    assert hidden.code is missing.code is ErrorCode.UNKNOWN_RELATION
    assert hidden.message.replace(name, "zzz") == missing.message
    assert hidden.candidates == missing.candidates
    assert {k: str(v).replace(name, "zzz") for k, v in hidden.details.items()} == {
        k: str(v) for k, v in missing.details.items()
    }


@pytest.mark.parametrize(
    ("who", "source", "name", "sql"),
    [
        ("ana", None, "marketing", "SELECT count(*) FROM {}.campaigns"),
        ("ana", None, "marketing", "SELECT * FROM {}.main.campaigns"),
        ("ana", "shop", "marketing", "SELECT * FROM {}.campaigns"),
        ("mo", None, "shop", "SELECT count(*) FROM {}.orders"),
        (
            "mo",
            None,
            "shop",
            "SELECT a.campaign_id FROM marketing.attributed_orders a JOIN {}.orders o ON o.id = a.order_id",
        ),
        ("mo", "marketing", "shop", "SELECT count(*) FROM {}.customers"),
    ],
)
def test_h1_a_hidden_source_fails_like_a_missing_one(
    app: Warded, who: str, source: str | None, name: str, sql: str
) -> None:
    hidden = _error(app, who, sql.format(name), source)
    missing = _error(app, who, sql.format("zzz"), source)
    _same_refusal(hidden, missing, name)
    with pytest.raises(WardedError) as explained:
        app.explain_query(as_(who), ExplainQueryRequest(sql=sql.format(name), source=source))
    _same_refusal(explained.value, missing, name)


@pytest.fixture
def mixed_app(demo_data: Path, tmp_path: Path) -> Iterator[Warded]:
    """The demo plus a role that queries shop and may only discover marketing (bea)."""
    target = tmp_path / "demo"
    target.mkdir()
    for name in ("warded.yaml", "sources.yaml"):
        shutil.copy2(DEMO_DIR / name, target / name)
    shutil.copytree(DEMO_DIR / "models", target / "models")
    (target / "data").symlink_to(demo_data, target_is_directory=True)
    policies = yaml.safe_load((DEMO_DIR / "policies.yaml").read_text(encoding="utf-8"))
    analyst = policies["roles"]["analyst"]
    policies["roles"]["looker"] = {
        "description": "Queries shop; may only see that marketing exists.",
        "grants": [*analyst["grants"], {"path": "marketing", "privileges": ["discover"]}],
        "masks": analyst["masks"],
        "row_filters": analyst["row_filters"],
    }
    policies["principals"].append({"subject": "bea", "roles": ["looker"]})
    (target / "policies.yaml").write_text(yaml.safe_dump(policies), encoding="utf-8")
    with Warded(load_project(target), environ={}) as warded:
        warded.audit_sink = MemorySink()
        yield warded


@pytest.mark.parametrize("source", [None, "shop"])
def test_h1_a_source_the_caller_can_see_but_not_query_is_cross_source_denied(
    mixed_app: Warded, source: str | None
) -> None:
    error = _error(mixed_app, "bea", "SELECT count(*) FROM marketing.campaigns", source)
    assert error.code is ErrorCode.CROSS_SOURCE_DENIED
    assert error.details["source"] == "marketing"


def test_h1_a_pinned_call_naming_a_visible_source_is_cross_source_denied(app: Warded) -> None:
    error = _error(app, "ada", "SELECT count(*) AS n FROM marketing.campaigns", "shop")
    assert error.code is ErrorCode.CROSS_SOURCE_DENIED  # corpus case xs-016


# =========================================================================== L2


@pytest.mark.parametrize(
    ("sql", "name"),
    [
        ("SELECT * FROM customers NATURAL JOIN customers", "customers"),
        ("SELECT count(*) FROM customers JOIN customers ON 1 = 1", "customers"),
        ("SELECT count(*) FROM orders, main.orders", "orders"),
        ("SELECT count(*) FROM orders o JOIN customers o ON o.id = 1", "o"),
        ("WITH c AS (SELECT 1 AS x) SELECT * FROM c, c", "c"),
    ],
)
def test_l2_a_name_used_twice_in_one_from_clause_is_ambiguous(
    make_app: Make, sql: str, name: str
) -> None:
    app, sink = make_app()
    error = _error(app, "ana", sql, "shop")
    assert error.code is ErrorCode.AMBIGUOUS_NAME
    assert error.details == {"name": name} and error.position is not None
    (event,) = sink.events
    assert event.error_code is ErrorCode.AMBIGUOUS_NAME


def test_l2_qualification_translates_optimizer_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from warded.sql import qualify as wqualify

    def broken(message: str) -> Callable[..., object]:
        def fail(*args: object, **kwargs: object) -> object:
            raise OptimizeError(message)

        return fail

    ast = sqlglot.parse_one("SELECT a FROM t")
    for message, code in [
        ("Alias already used: t", ErrorCode.AMBIGUOUS_NAME),
        ("Something SQLGlot cannot do", ErrorCode.UNSUPPORTED_SQL),
    ]:
        monkeypatch.setattr(wqualify, "qualify", broken(message))
        with pytest.raises(WardedError) as exc:
            wqualify.qualify_columns(ast, schema={}, denied={}, dialect="duckdb")
        assert exc.value.code is code and "SQLGlot" not in exc.value.message


def test_l2_other_sqlglot_errors_fail_safe_to_a_stable_code(make_app: Make) -> None:
    class Broken:
        def plan(self, *args: object, **kwargs: object) -> object:
            raise OptimizeError("Unknown table near main.customers")

    app, sink = make_app(planner=Broken())
    error = _error(app, "ana", "SELECT id FROM customers", "shop")
    assert error.code is ErrorCode.UNSUPPORTED_SQL
    assert "customers" not in error.message and error.details == {"construct": "analysis"}
    (event,) = sink.events
    assert event.error_code is ErrorCode.UNSUPPORTED_SQL


# =========================================================================== N7

CONVERSION = "SELECT id FROM campaigns WHERE CAST(name AS INTEGER) = 1"


def test_n7_backend_text_reaches_the_log_only_at_debug_level(
    app: Warded, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="warded")
    error = _error(app, "mo", CONVERSION, "marketing")
    error_id = error.details["error_id"]
    assert isinstance(error_id, str) and error_id in caplog.text
    assert "class=conversion" in caplog.text
    assert "convert" not in caplog.text.lower() and "EMEA" not in caplog.text
    caplog.clear()
    caplog.set_level(logging.DEBUG, logger="warded")
    again = _error(app, "mo", CONVERSION, "marketing")
    debug = [r for r in caplog.records if r.levelno == logging.DEBUG]
    assert any(str(again.details["error_id"]) in r.getMessage() for r in debug)
    assert any("convert" in r.getMessage().lower() for r in debug)


def test_n7_internal_faults_log_their_class_not_their_text(
    make_app: Make, caplog: pytest.LogCaptureFixture
) -> None:
    class Broken:
        def plan(self, *args: object, **kwargs: object) -> object:
            raise RuntimeError("value jane.doe@example.com in main.customers")

    app, _ = make_app(planner=Broken())
    caplog.set_level(logging.INFO, logger="warded")
    assert _error(app, "ana", "SELECT 1 AS x", "shop").code is ErrorCode.INTERNAL_ERROR
    assert "RuntimeError" in caplog.text and "jane" not in caplog.text
    caplog.clear()
    caplog.set_level(logging.DEBUG, logger="warded")
    _error(app, "ana", "SELECT 1 AS x", "shop")
    assert "jane" in caplog.text  # the traceback, at DEBUG level only


def test_n7_the_cli_debug_flag_turns_on_debug_logs(demo_data: Path) -> None:
    from typer.testing import CliRunner

    from warded.surfaces import cli

    config = str(DEMO_DIR / "warded.yaml")
    args = ["-c", config, "--as", "mo", "sql", CONVERSION, "--source", "marketing"]
    try:
        quiet = CliRunner().invoke(cli.app, args)
        assert quiet.exit_code == 1 and "convert" not in quiet.stderr.lower()
        loud = CliRunner().invoke(cli.app, ["--debug", *args])
        assert loud.exit_code == 1 and "convert" in loud.stderr.lower()
    finally:
        log = logging.getLogger("warded")
        for handler in list(log.handlers):
            log.removeHandler(handler)
        log.setLevel(logging.NOTSET)
        log.propagate = True


# =========================================================================== L1


def _client(app: Warded) -> TestClient:
    from warded.surfaces.rest import create_app

    return TestClient(create_app(app))


SQL_WITH_LITERAL = {"sql": "SELECT email FROM customers WHERE name = 'Jane'", "source": "shop"}


@pytest.mark.parametrize(
    ("headers", "body", "status", "code", "subject", "fingerprint"),
    [
        # Security review 5 (N1): a body without valid credentials is never parsed or
        # tokenized, only hashed as it is read; nor is a body that is not a JSON object.
        ({}, SQL_WITH_LITERAL, 401, "UNAUTHENTICATED", None, "body"),
        (
            {"Authorization": "Bearer nope"},
            SQL_WITH_LITERAL,
            401,
            "UNAUTHENTICATED",
            None,
            "body",
        ),
        (
            {"Authorization": f"Bearer {DEMO_TOKENS['ana']}"},
            {**SQL_WITH_LITERAL, "bogus": 1},
            400,
            "INVALID_REQUEST",
            "ana",
            "tokens",
        ),
        (
            {"Authorization": f"Bearer {DEMO_TOKENS['ana']}"},
            b"{not json",
            400,
            "INVALID_REQUEST",
            "ana",
            "body",
        ),
        ({}, b"{not json", 401, "UNAUTHENTICATED", None, "body"),
    ],
)
def test_l1_every_rest_refusal_is_audited(
    make_app: Make,
    headers: dict[str, str],
    body: object,
    status: int,
    code: str,
    subject: str | None,
    fingerprint: str,
) -> None:
    app, sink = make_app()
    client = _client(app)
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    response = client.post(
        "/v1/query/sql", content=raw, headers={**headers, "Content-Type": "application/json"}
    )
    assert (response.status_code, response.json()["code"]) == (status, code)
    (event,) = sink.events
    assert (event.tool, event.surface, event.error_code) == ("query_sql", "rest", code)
    assert response.json()["query_id"] == event.query_id
    assert (event.principal.subject if event.principal else None) == subject
    if fingerprint == "tokens":
        assert event.sql_fingerprint is not None
        assert event.sql_fingerprint.startswith("sha256-tokens:")
        assert event.sql is not None and "Jane" not in event.sql  # literals stay redacted
        assert event.objects == ["customers"]
    else:
        assert event.sql_fingerprint == "sha256-body:" + hashlib.sha256(raw).hexdigest()
        assert event.sql is None and event.objects == []


# =========================================================================== N4


def test_n4_get_routes_take_their_own_fields_as_query_parameters(app: Warded) -> None:
    client = _client(app)
    auth = {"Authorization": f"Bearer {DEMO_TOKENS['ana']}"}
    found = client.get(
        "/v1/search", params=[("query", "revenue"), ("kinds", "metric")], headers=auth
    )
    assert found.status_code == 200 and {h["kind"] for h in found.json()["hits"]} == {"metric"}
    tables = client.get(
        "/v1/namespace", params={"path": "shop.default.main", "kind": "table"}, headers=auth
    )
    assert tables.status_code == 200
    assert {e["kind"] for e in tables.json()["entries"]} == {"table"}
    wrong = client.get(
        "/v1/namespace", params={"path": "shop.default.main", "kinds": "table"}, headers=auth
    )
    assert wrong.status_code == 400 and wrong.json()["code"] == "INVALID_REQUEST"
    assert "kinds" in wrong.json()["message"]
    spec = client.get("/openapi.json").json()

    def parameters(path: str) -> dict[str, dict[str, object]]:
        return {p["name"]: p for p in spec["paths"][path]["get"]["parameters"]}

    search, namespace = parameters("/v1/search"), parameters("/v1/namespace")
    assert search["kinds"]["explode"] is True and search["query"]["required"] is True
    assert "kind" in namespace and "kinds" not in namespace
    assert "explode" not in namespace["kind"]
    relation = parameters("/v1/relations/{name}")
    assert relation["name"]["in"] == "path" and relation["detail"]["in"] == "query"


# =========================================================================== N1


@pytest.mark.parametrize("who", ["ana", "mo", "ada", "gus"])
@pytest.mark.parametrize("query", ["email", "customer id", "name", "region country"])
def test_n1_search_marks_fields_queryable_as_describe_does(
    app: Warded, who: str, query: str
) -> None:
    hits = app.search_glossary(
        as_(who), SearchGlossaryRequest(query=query, kinds=["field"], limit=50)
    ).hits
    for hit in hits:
        dataset, _, field = hit.name.rpartition(".")
        described = app.describe_relation(as_(who), DescribeRelationRequest(name=dataset))
        access = {c.name: c.access for c in described.columns}[field]
        assert hit.queryable == (described.queryable and access != "denied"), hit.name


def test_n1_fields_excluded_for_marketing_are_not_queryable(app: Warded) -> None:
    def queryable(query: str) -> dict[str, bool]:
        request = SearchGlossaryRequest(query=query, kinds=["field"], limit=50)
        return {h.name: h.queryable for h in app.search_glossary(as_("mo"), request).hits}

    found = {**queryable("email"), **queryable("customer id")}
    assert found["semantic.default.commerce.customers.email"] is False
    assert found["semantic.default.commerce.orders.customer_id"] is False
    assert found["semantic.default.commerce.customers.id"] is False
    assert found["semantic.default.commerce.orders.id"] is True


# =========================================================================== N2


@pytest.mark.parametrize(
    ("construct", "unpinned", "pinned"),
    [
        (
            "LATERAL",
            "SELECT c.id, x.n FROM shop.customers c, LATERAL (SELECT count(*) AS n"
            " FROM shop.orders o WHERE o.customer_id = c.id) x ORDER BY c.id LIMIT 5",
            "SELECT c.id, (SELECT count(*) FROM orders o WHERE o.customer_id = c.id) AS n"
            " FROM customers c ORDER BY c.id LIMIT 5",
        ),
        (
            "ASOF JOIN",
            "SELECT o.id, c.id AS cid FROM shop.orders o ASOF JOIN shop.customers c"
            " ON o.customer_id = c.id AND o.order_date >= c.signup_date ORDER BY o.id LIMIT 5",
            "SELECT o.id, c.id AS cid FROM orders o JOIN customers c"
            " ON o.customer_id = c.id AND o.order_date >= c.signup_date ORDER BY o.id LIMIT 5",
        ),
    ],
)
def test_n2_duckdb_only_constructs_run_in_the_federation_engine(
    app: Warded, construct: str, unpinned: str, pinned: str
) -> None:
    result = app.query_sql(as_("ana"), QuerySqlRequest(sql=unpinned))
    assert result.annotations.federated
    assert any(construct in w for w in result.annotations.warnings)
    assert result.rows == _rows(app, "ana", pinned, "shop")


def test_n2_a_positional_join_runs_in_the_federation_engine(app: Warded) -> None:
    result = app.query_sql(
        as_("ana"),
        QuerySqlRequest(
            sql="SELECT c.id, o.id AS oid FROM shop.customers c POSITIONAL JOIN shop.orders o"
            " ORDER BY c.id LIMIT 5"
        ),
    )
    assert result.annotations.federated
    assert any("POSITIONAL JOIN" in w for w in result.annotations.warnings)
    first = _rows(app, "ana", "SELECT id FROM customers ORDER BY id LIMIT 5", "shop")
    assert [[r[0]] for r in result.rows] == first


def test_n2_a_whole_row_reference_carries_only_governed_values(app: Warded) -> None:
    result = app.query_sql(
        as_("ana"), QuerySqlRequest(sql="SELECT c FROM shop.customers c ORDER BY c.id LIMIT 3")
    )
    rows = [r[0] for r in result.rows]
    assert all(isinstance(r, dict) and r["email"] == "***" for r in rows)
    assert result.columns[0].masked and result.annotations.masked_columns == ["c"]
    plain = _rows(app, "ana", "SELECT id, name FROM customers ORDER BY id LIMIT 3", "shop")
    assert [[r["id"], r["name"]] for r in rows] == plain  # type: ignore[index]


def test_n2_without_federation_the_construct_is_unsupported(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=with_project(demo_config, federation={"enabled": False}))
    error = _error(app, "ana", "SELECT c FROM shop.customers c LIMIT 1")
    assert error.code is ErrorCode.UNSUPPORTED_SQL
    assert error.details == {"construct": "whole-row reference", "source": "shop"}


def test_n2_no_filter_is_pushed_below_an_asof_or_positional_join(app: Warded) -> None:
    explained = app.explain_query(
        as_("ana"),
        ExplainQueryRequest(
            sql="SELECT c.id FROM shop.customers c POSITIONAL JOIN shop.orders o"
            " WHERE o.status = 'shipped' AND c.id > 3"
        ),
    )
    assert explained.federated
    for fragment in explained.fragments:  # each side is read whole, then joined by position
        assert "shipped" not in fragment.sql and "> 3" not in fragment.sql
        assert "WHERE" not in fragment.sql.split(") AS")[-1]


@pytest.mark.parametrize(
    ("sql", "rows"),
    [
        ("SELECT #1 FROM shop.customers ORDER BY 1 LIMIT 2", [[1], [2]]),
        ("SELECT TRY_CAST(name AS INTEGER) AS n FROM shop.customers LIMIT 1", [[None]]),
        ("SELECT count(*) AS n FROM (SELECT id FROM shop.customers USING SAMPLE 5 ROWS)", [[5]]),
    ],
)
def test_n2_sql_the_source_cannot_run_as_written_runs_in_the_hub(
    app: Warded, sql: str, rows: list[list[object]]
) -> None:
    result = app.query_sql(as_("ana"), QuerySqlRequest(sql=sql))
    assert result.annotations.federated and result.rows == rows
    assert any("federation engine" in w for w in result.annotations.warnings)


def test_n2_without_federation_a_render_refusal_stays_unsupported(
    make_app: Make, demo_config: LoadedConfig
) -> None:
    app, _ = make_app(config=with_project(demo_config, federation={"enabled": False}))
    error = _error(app, "ana", "SELECT TRY_CAST(name AS INTEGER) AS n FROM shop.customers")
    assert error.code is ErrorCode.UNSUPPORTED_SQL
    assert error.details["dialect"] == "sqlite"


@pytest.mark.parametrize(
    ("sql", "dialect", "construct"),
    [
        ("SELECT c FROM t AS c", "postgres", "whole-row reference"),
        ("SELECT #1 FROM t", "mysql", "positional column reference"),
        ("SELECT a FROM t GROUP BY ALL", "postgres", "GROUP BY ALL"),
        ("SELECT a FROM t ORDER BY ALL", "mysql", "ORDER BY ALL"),
        ("SELECT a FROM t GROUP BY ROLLUP (a)", "mysql", "ROLLUP, CUBE or GROUPING SETS"),
        ("SELECT a[1] FROM t", "mysql", "list or struct access"),
        ("SELECT list_transform(a, x -> x + 1) FROM t", "postgres", "lambda"),
        ("SELECT a FROM t UNION BY NAME SELECT a FROM u", "postgres", "set operation BY NAME"),
        ("SELECT * FROM t ASOF JOIN u ON t.a >= u.a", "postgres", "ASOF JOIN"),
        ("SELECT * FROM t, LATERAL (SELECT t.a) x", "postgres", None),
        ("SELECT a FROM t GROUP BY ROLLUP (a)", "postgres", None),
        ("SELECT a FROM t GROUP BY ALL", "snowflake", None),
    ],
)
def test_n2_constructs_a_backend_cannot_run(sql: str, dialect: str, construct: str | None) -> None:
    from warded.plan.planner import PlannerImpl
    from warded.sql.qualify import qualify_columns
    from warded.types import DataType

    ast = sqlglot.parse_one(sql, read="duckdb")
    if construct == "whole-row reference":  # SQLGlot marks one while qualifying
        schema = {"t": [("a", DataType.INTEGER)]}
        ast = qualify_columns(ast, schema=schema, denied={}, dialect="duckdb")
    assert PlannerImpl._foreign_construct(ast, "duckdb", dialect) == construct
    assert PlannerImpl._foreign_construct(ast, dialect, dialect) is None
