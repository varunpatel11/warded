"""Regressions for the first security review (F1-F8), through the real service on the
demo project. The decisions behind each fix are in docs/DECISIONS.md."""

from __future__ import annotations

import dataclasses
import re
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

import duckdb
import pytest
import yaml

from support.project import with_project
from tests_paths import DEMO_DIR
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig, load_project
from warded.connectors.base import classify_backend_error
from warded.context import Credentials
from warded.contracts import (
    DescribeRelationRequest,
    ExplainGrantsRequest,
    ExplainQueryRequest,
    QuerySemanticRequest,
    QuerySqlRequest,
    SemanticQuerySpec,
)
from warded.errors import ErrorCode, WardedError
from warded.service import Warded, build_components
from warded.types import Surface

Make = Callable[..., tuple[Warded, MemorySink]]
EMEA_CAMPAIGNS = 8


def as_(subject: str) -> Credentials:
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


@pytest.fixture
def app(make_app: Make) -> Warded:
    return make_app()[0]


def _sql(app: Warded, who: str, sql: str, source: str | None = None) -> list[list[object]]:
    return app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source, page_size=1000)).rows


def _code(app: Warded, who: str, sql: str, source: str | None = None) -> ErrorCode:
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_(who), QuerySqlRequest(sql=sql, source=source))
    return exc.value.code


# =========================================================================== F1


def test_f1_recursive_self_reference_reads_the_governed_table(app: Warded) -> None:
    rows = app.query_sql(
        as_("mo"),
        QuerySqlRequest(
            sql="WITH RECURSIVE campaigns AS (SELECT * FROM campaigns) SELECT * FROM campaigns",
            source="marketing",
        ),
    )
    region = [c.name for c in rows.columns].index("region")
    assert len(rows.rows) == EMEA_CAMPAIGNS and {r[region] for r in rows.rows} == {"EMEA"}
    anchor = (
        "WITH RECURSIVE campaigns AS (SELECT * FROM campaigns UNION ALL"
        " SELECT * FROM campaigns WHERE false) SELECT count(*) AS n FROM campaigns"
    )
    assert _sql(app, "mo", anchor, "marketing") == [[EMEA_CAMPAIGNS]]
    governed = _sql(app, "mo", "SELECT count(*) AS n FROM attributed_orders", "marketing")
    later = (
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3),"
        " attributed_orders AS (SELECT * FROM attributed_orders)"
        " SELECT count(*) AS n FROM attributed_orders"
    )
    assert _sql(app, "mo", later, "marketing") == governed


@pytest.mark.parametrize(
    "sql",
    [
        "WITH RECURSIVE duckdb_tables AS (SELECT * FROM duckdb_tables) SELECT * FROM duckdb_tables",
        'WITH RECURSIVE "/etc/passwd" AS (SELECT * FROM "/etc/passwd") SELECT * FROM "/etc/passwd"',
    ],
)
def test_f1_self_reference_to_a_backend_object_is_unknown(app: Warded, sql: str) -> None:
    assert _code(app, "mo", sql, "marketing") is ErrorCode.UNKNOWN_RELATION


def test_f1_unpinned_query_with_a_self_shadowing_cte_stays_governed(app: Warded) -> None:
    sql = (
        "WITH RECURSIVE campaigns AS (SELECT * FROM campaigns) SELECT c.region, count(*) AS n"
        " FROM campaigns c JOIN marketing.ad_spend_daily a ON a.campaign_id = c.id"
        " GROUP BY c.region"
    )
    assert [r[0] for r in _sql(app, "mo", sql)] == ["EMEA"]


def test_f1_explain_shows_the_renamed_cte_and_its_policy(app: Warded) -> None:
    explained = app.explain_query(
        as_("mo"),
        ExplainQueryRequest(
            sql="WITH RECURSIVE campaigns AS (SELECT * FROM campaigns) SELECT * FROM campaigns",
            source="marketing",
        ),
    )
    (fragment,) = explained.fragments
    assert "__wardedcte_1" in fragment.sql and "region = 'EMEA'" in fragment.sql
    assert [p.row_rules for p in explained.policies] == [["region_campaigns"]]


# =========================================================================== F2


@pytest.fixture
def browser_app(demo_data: Path, tmp_path: Path) -> Iterator[Warded]:
    """The demo plus a discover-only role on marketing (subject bob)."""
    target = tmp_path / "demo"
    target.mkdir()
    for name in ("warded.yaml", "sources.yaml"):
        shutil.copy2(DEMO_DIR / name, target / name)
    shutil.copytree(DEMO_DIR / "models", target / "models")
    (target / "data").symlink_to(demo_data, target_is_directory=True)
    policies = yaml.safe_load((DEMO_DIR / "policies.yaml").read_text(encoding="utf-8"))
    policies["roles"]["browser"] = {
        "description": "May browse marketing but not query it.",
        "grants": [{"path": "marketing", "privileges": ["discover"]}],
    }
    policies["principals"].append({"subject": "bob", "roles": ["browser"]})
    (target / "policies.yaml").write_text(yaml.safe_dump(policies), encoding="utf-8")
    config: LoadedConfig = load_project(target)
    with Warded(config, environ={}) as app:
        app.audit_sink = MemorySink()
        yield app


@pytest.mark.parametrize(
    ("sql", "source"),
    [
        ("SELECT 1 AS x", "marketing"),
        ("SELECT 1 AS x", None),
        (
            "WITH RECURSIVE campaigns AS (SELECT * FROM campaigns) SELECT * FROM campaigns",
            "marketing",
        ),
        ("SELECT * FROM campaigns", "marketing"),
    ],
)
def test_f2_discover_alone_runs_no_sql(browser_app: Warded, sql: str, source: str | None) -> None:
    assert _code(browser_app, "bob", sql, source) is ErrorCode.RELATION_DENIED
    with pytest.raises(WardedError) as exc:
        browser_app.explain_query(as_("bob"), ExplainQueryRequest(sql=sql, source=source))
    assert exc.value.code is ErrorCode.RELATION_DENIED


def test_f2_sql_that_names_no_table_needs_the_source_gate(app: Warded) -> None:
    assert _sql(app, "mo", "SELECT 1 AS x", "marketing") == [[1]]
    assert _code(app, "mo", "SELECT 1 AS x", "shop") is ErrorCode.UNKNOWN_SOURCE
    assert _code(app, "gus", "SELECT 1 AS x") is ErrorCode.RELATION_DENIED


# =========================================================================== F3


@pytest.mark.parametrize(
    "spec",
    [
        {"metrics": ["revenue"], "dimensions": ["orders.customer_id"]},
        {
            "metrics": ["revenue"],
            "filters": [{"field": "orders.customer_id", "op": "=", "value": 5}],
        },
        {"metrics": ["order_count"], "filters": [{"field": "customers.id", "op": "=", "value": 5}]},
    ],
)
def test_f3_keys_that_join_to_an_excluded_field_are_excluded(app: Warded, spec: dict) -> None:
    with pytest.raises(WardedError) as exc:
        app.query_semantic(as_("mo"), QuerySemanticRequest.model_validate(spec))
    assert exc.value.code is ErrorCode.COLUMN_DENIED


def test_f3_aggregates_still_work_and_describe_shows_the_key_denied(app: Warded) -> None:
    result = app.query_semantic(
        as_("mo"), QuerySemanticRequest(metrics=["revenue"], dimensions=["customers.country"])
    )
    assert result.rows
    orders = app.describe_relation(
        as_("mo"), DescribeRelationRequest(name="semantic.default.commerce.orders")
    )
    assert {c.name: c.access for c in orders.columns}["customer_id"] == "denied"


def test_f3_the_engine_closes_exclusions_even_when_the_policy_omits_the_key(
    demo_config: LoadedConfig, demo_data: Path
) -> None:
    roles = dict(demo_config.policies.roles)
    marketing = roles["marketing"]
    grants = [g for g in marketing.grants if g.path != "semantic.default.commerce.orders"]
    roles["marketing"] = marketing.model_copy(update={"grants": grants})
    loose = dataclasses.replace(
        demo_config, policies=demo_config.policies.model_copy(update={"roles": roles})
    )
    parts = build_components(with_project(loose, audit={"sink": "none"}), environ={})
    with Warded(loose, environ={}, components=parts) as app:
        with pytest.raises(WardedError) as exc:
            app.query_semantic(
                as_("mo"),
                QuerySemanticRequest(metrics=["revenue"], dimensions=["orders.customer_id"]),
            )
        assert exc.value.code is ErrorCode.COLUMN_DENIED
        view = app.explain_grants(
            as_("mo"), ExplainGrantsRequest(object="semantic.default.commerce.orders")
        )
        assert {c.name: c.access for c in view.columns}["customer_id"] == "denied"
    findings = [f for f in parts.policy.lint() if f.code == "POLICY_KEY_EXPOSED"]
    assert [f.severity for f in findings] == ["warning"]
    assert "commerce.orders.customer_id" in findings[0].message


# =========================================================================== F4


def test_f4_backend_errors_reach_the_caller_without_backend_text(make_app: Make) -> None:
    app, sink = make_app()
    sql = "SELECT id FROM campaigns WHERE CAST(name AS INTEGER) = 1"
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_("mo"), QuerySqlRequest(sql=sql, source="marketing"))
    error = exc.value
    assert error.code is ErrorCode.SOURCE_ERROR
    assert error.details["error_class"] == "conversion" and error.details["error_id"]
    text = error.to_detail().model_dump_json()
    assert "EMEA" not in text and "Sale" not in text and "INT32" not in text
    (event,) = sink.events
    assert event.error_code is ErrorCode.SOURCE_ERROR


def test_f4_classify_backend_error_keeps_values_out_of_the_message() -> None:
    leaked = duckdb.ConversionException("Could not convert string 'jane.doe@example.com' to INT32")
    error = classify_backend_error(leaked, source="marketing", dialect="duckdb")
    assert error.code is ErrorCode.SOURCE_ERROR
    assert "jane" not in error.message and error.details["error_class"] == "conversion"
    missing = classify_backend_error(
        Exception("Catalog Error: Table with name secret_table does not exist! Did you mean x?"),
        source="marketing",
        dialect="duckdb",
    )
    assert "secret_table" not in missing.message and missing.details["error_class"] == "binder"


def test_f4_internal_errors_carry_no_detail(make_app: Make) -> None:
    class Broken:
        def plan(self, *args: object, **kwargs: object) -> object:
            raise WardedError(ErrorCode.INTERNAL_ERROR, "planner bug near main.customers")

    app, _ = make_app(planner=Broken())
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_("mo"), QuerySqlRequest(sql="SELECT 1 AS x", source="marketing"))
    assert exc.value.code is ErrorCode.INTERNAL_ERROR
    assert "customers" not in exc.value.message


# =========================================================================== F5


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT length(repeat(repeat('x', 1000000), 1000000)) AS n",
        "SELECT length(format('{:>200000000}', 1)) AS n",
        "SELECT printf('%200000000d', 1) AS n",
        "SELECT repeat(name, id) AS s FROM campaigns",
    ],
)
def test_f5_built_values_are_bounded(app: Warded, sql: str) -> None:
    assert _code(app, "mo", sql, "marketing") is ErrorCode.LIMIT_EXCEEDED


def test_f5_ordinary_formatting_still_works(app: Warded) -> None:
    rows = _sql(
        app,
        "mo",
        "SELECT lpad(CAST(id AS VARCHAR), 4, '0') AS a, printf('%05d', id) AS b,"
        " format('{:>6}', channel) AS c, repeat('-', 3) AS d FROM campaigns ORDER BY id LIMIT 1",
        "marketing",
    )
    assert rows[0][0] == rows[0][1][1:] and rows[0][3] == "---"


# =========================================================================== F6


def test_f6_explain_hides_what_the_caller_cannot_discover(app: Warded) -> None:
    spec = SemanticQuerySpec(metrics=["revenue"], dimensions=["customers.country"])
    mo = app.explain_query(as_("mo"), ExplainQueryRequest(semantic=spec))
    text = mo.model_dump_json()
    assert "main.customers" not in text and "email" not in text and "__warded_t" not in text
    # shop is hidden from mo: its fragments carry no backend name or dialect (review 3)
    assert {(f.source, f.dialect) for f in mo.fragments} == {("semantic", "semantic")}
    assert mo.sources == ["semantic"] and "shop" not in text and "sqlite" not in text
    assert {r for p in mo.policies for r in p.row_rules} >= {"region_customers"}
    assert {p.relation for p in mo.policies} <= {
        "semantic.default.commerce.customers",
        "semantic.default.commerce.orders",
        "semantic.default.commerce.order_items",
    }
    assert all(i.startswith("semantic.") for line in mo.lineage for i in line.inputs)
    ana = app.explain_query(as_("ana"), ExplainQueryRequest(semantic=spec))
    assert "main.customers" in ana.fragments[0].sql  # ana may discover shop


def test_f6_cross_source_explain_hides_only_the_hidden_side(app: Warded) -> None:
    roas = app.explain_query(
        as_("mo"),
        ExplainQueryRequest(
            semantic=SemanticQuerySpec(metrics=["roas"], dimensions=["campaigns.channel"])
        ),
    )
    hidden = "-- hidden: reads relations your role cannot discover"
    marketing = [f.sql for f in roas.fragments if f.source == "marketing"]
    shop = [f.sql for f in roas.fragments if f.source == "semantic"]  # named for review 3
    assert len(marketing) == 3 and len(shop) == 2
    assert roas.sources == ["marketing", "semantic"]
    # mo may discover marketing: its fragments are shown whole, with the EMEA row rule
    assert all("FROM main.campaigns AS __warded_t WHERE" in sql for sql in marketing)
    assert all("__warded_t.region = 'EMEA'" in sql for sql in marketing)
    # ... but not shop: those fragments, and the remainder joining them, are hidden
    assert shop == [hidden, hidden] and roas.remainder_sql == hidden
    assert "main.orders" not in roas.model_dump_json()
    assert "shop" not in roas.model_dump_json() and "sqlite" not in roas.model_dump_json()


def test_f6_result_warnings_name_hidden_relations_by_their_datasets(app: Warded) -> None:
    result = app.query_semantic(
        as_("mo"), QuerySemanticRequest(metrics=["roas"], dimensions=["campaigns.channel"])
    )
    text = " ".join(result.annotations.warnings)
    assert "shop.default.main" not in text
    assert "semantic.default.growth.order_items" in text  # the dataset that read it
    assert "marketing.default.main.campaigns" in text  # mo may discover marketing


# =========================================================================== F7


def test_f7_unpinned_sql_runs_where_its_functions_exist(app: Warded) -> None:
    result = app.query_sql(
        as_("ana"),
        QuerySqlRequest(sql="SELECT regexp_extract(email, '@.*') AS d FROM shop.customers LIMIT 5"),
    )
    assert len(result.rows) == 5 and result.annotations.federated
    assert all("@" not in str(r[0]) for r in result.rows)  # the masked value has no domain


# =========================================================================== F8


@pytest.mark.parametrize(
    ("sql", "code", "objects"),
    [
        (
            "DELETE FROM customers WHERE email = 'jane@example.com'",
            ErrorCode.WRITE_DENIED,
            ["customers"],
        ),
        ("SELECT 1; DROP TABLE main.customers", ErrorCode.MULTI_STATEMENT, ["main.customers"]),
    ],
)
def test_f8_refused_sql_is_fingerprinted_and_searchable(
    make_app: Make, sql: str, code: ErrorCode, objects: list[str]
) -> None:
    app, sink = make_app()
    with pytest.raises(WardedError) as exc:
        app.query_sql(as_("ana"), QuerySqlRequest(sql=sql, source="shop"))
    assert exc.value.code is code
    (event,) = sink.events
    assert event.outcome == "denied" and event.objects == objects
    assert event.sql_fingerprint is not None
    assert re.fullmatch(r"sha256-tokens:[0-9a-f]{64}", event.sql_fingerprint)
    assert event.sql is not None and "jane" not in event.sql  # literals stay redacted
