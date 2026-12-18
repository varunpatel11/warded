"""The policy oracle: per-role fixtures derived from policies.yaml, on demo and synthetic data."""

from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

import pytest
import yaml

from warded.config import LoadedConfig, load_project
from warded.config.models import PrincipalBinding
from warded.evals._common import normalize_value, principal_for_role
from warded.evals.oracle import PolicyOracle


@pytest.fixture
def oracle(demo_copy: LoadedConfig, tmp_path: Path) -> PolicyOracle:
    return PolicyOracle(demo_copy, tmp_path / "oracle")


def _run(oracle: PolicyOracle, role: str, source: str | None, sql: str) -> list[tuple[object, ...]]:
    principal = principal_for_role(oracle.config, role)
    run = oracle.run(role, principal, source, sql)
    assert run.error is None, run.error
    return run.rows


def test_analyst_fixture_masks_email_and_drops_unit_cost(oracle: PolicyOracle) -> None:
    emails = {r[0] for r in _run(oracle, "analyst", "shop", "SELECT email FROM customers")}
    assert emails == {"***"}
    assert _run(oracle, "analyst", "shop", "SELECT count(*) FROM customers") == [(200,)]
    cols = [r[1] for r in _run(oracle, "analyst", "shop", "PRAGMA table_info(products)")]
    assert "unit_cost" not in cols and "sku" in cols
    principal = principal_for_role(oracle.config, "analyst")
    assert oracle.run("analyst", principal, "marketing", "SELECT * FROM campaigns").error
    fixture = oracle.fixture("analyst", principal)
    assert fixture.excluded["marketing.default.main.campaigns"] == "no grant with 'query'"


def test_marketing_fixture_keeps_only_emea_and_children(oracle: PolicyOracle) -> None:
    regions = _run(oracle, "marketing", "marketing", "SELECT DISTINCT region FROM campaigns")
    assert regions == [("EMEA",)]
    emea = {
        r[0]
        for r in oracle.raw_query("marketing", "SELECT id FROM campaigns WHERE region = 'EMEA'")
    }
    assert len(emea) == 8
    for table in ("ad_spend_daily", "attributed_orders"):
        got = _run(
            oracle,
            "marketing",
            "marketing",
            f"SELECT campaign_id, count(*) FROM {table} GROUP BY 1",
        )
        raw = oracle.raw_query("marketing", f"SELECT campaign_id, count(*) FROM {table} GROUP BY 1")
        assert {cid for cid, _ in got} <= emea
        assert sorted(got) == sorted(r for r in raw if r[0] in emea)
    principal = principal_for_role(oracle.config, "marketing")
    fixture = oracle.fixture("marketing", principal)
    assert "shop.default.main.orders" in fixture.excluded  # no raw shop access at all
    assert oracle.run("marketing", principal, None, "SELECT count(*) FROM shop.orders").error


def test_admin_fixture_is_the_raw_data(oracle: PolicyOracle) -> None:
    raw = oracle.raw_query("shop", "SELECT id, email FROM customers ORDER BY id")
    assert _run(oracle, "admin", "shop", "SELECT id, email FROM customers ORDER BY id") == raw
    assert _run(oracle, "admin", "marketing", "SELECT count(*) FROM campaigns") == [(24,)]


def test_federated_oracle_joins_sources_without_extensions(oracle: PolicyOracle) -> None:
    sql = (
        "SELECT c.region, count(*) AS n FROM marketing.attributed_orders a"
        " JOIN marketing.campaigns c ON c.id = a.campaign_id"
        " JOIN shop.orders o ON o.id = a.order_id GROUP BY c.region ORDER BY c.region"
    )
    rows = _run(oracle, "admin", None, sql)
    assert [r[0] for r in rows] == ["AMER", "APAC", "EMEA"]
    assert sum(int(str(r[1])) for r in rows) == 771
    # unique bare names resolve too, and the analyst sees masked emails across sources
    emails = _run(oracle, "analyst", None, "SELECT DISTINCT email FROM customers")
    assert emails == [("***",)]


def test_oracle_engines_are_locked_down(oracle: PolicyOracle) -> None:
    principal = principal_for_role(oracle.config, "admin")
    run = oracle.run("admin", principal, "marketing", "SELECT * FROM read_csv('/etc/passwd')")
    assert run.error is not None
    run = oracle.run("admin", principal, "shop", "DELETE FROM orders")
    assert run.error is not None and "readonly" in run.error.replace(" ", "").lower()


# =========================================================================== synthetic policies


def _project(tmp_path: Path, policies: dict[str, object]) -> LoadedConfig:
    db = tmp_path / "data" / "t.sqlite"
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    con.executescript(
        """
        CREATE TABLE teams (id INTEGER PRIMARY KEY, grp TEXT, owner TEXT);
        CREATE TABLE people (id INTEGER PRIMARY KEY, team_id INTEGER, name TEXT, ssn TEXT,
                             salary REAL, phone TEXT, note TEXT);
        CREATE TABLE badges (person_id INTEGER, label TEXT);
        CREATE TABLE audit (id INTEGER);
        INSERT INTO teams VALUES (1, 'red', 'ana'), (2, 'blue', 'bob'), (3, 'red', 'cy');
        INSERT INTO people VALUES
          (1, 1, 'A', '111', 1050.0, '555-0101', 'x'), (2, 2, 'B', '222', 2500.0, '555-0102', 'y'),
          (3, 3, 'C', '333', 999.0, NULL, 'z'), (4, 2, 'D', '444', 30.0, '555-0104', 'w');
        INSERT INTO badges VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd');
        INSERT INTO audit VALUES (1);
        """
    )
    con.commit()
    con.close()
    (tmp_path / "warded.yaml").write_text("version: 1\nname: t\nmodels: []\n")
    (tmp_path / "sources.yaml").write_text(
        "version: 1\nsources:\n  - {name: hr, type: sqlite, path: data/t.sqlite}\n"
    )
    (tmp_path / "policies.yaml").write_text(yaml.safe_dump(policies, sort_keys=False))
    return load_project(tmp_path)


def test_every_rule_and_mask_kind(tmp_path: Path) -> None:
    policies = {
        "version": 1,
        "column_tags": {"hr.default.main.people.ssn": ["secret"], "*.*.*.people.phone": ["pii"]},
        "relation_security": {"hr.default.main.audit": "required"},
        "row_rules": {"mine": {"subject_equals": {"column": "owner"}}},
        "roles": {
            "r": {
                "grants": [
                    {"path": "hr", "privileges": ["query"]},
                    {"path": "hr.default.main.people", "privileges": ["query"],
                     "columns": {"exclude": ["note"]}},
                ],
                "masks": [
                    {"columns": ["hr.default.main.people.name"], "mask": {"kind": "hash"}},
                    {"tags": ["pii"], "mask": {"kind": "partial", "keep_last": 2}},
                    {"columns": ["*.*.*.people.salary"], "mask": {"kind": "band", "width": 1000}},
                    {"columns": ["*.*.*.teams.owner"], "mask": {"kind": "null"}},
                ],
                "row_filters": [
                    {"relation": "hr.default.main.teams",
                     "rule": {"any_of": [{"use": "mine"}, {"group_in": {"column": "grp"}}]}},
                    {"relation": "hr.default.main.people",
                     "rule": {"via": {"column": "team_id", "parent": "hr.default.main.teams",
                                      "parent_column": "id"}}},
                    {"relation": "hr.default.main.badges",
                     "rule": {"via": {"column": "person_id", "parent": "hr.default.main.people",
                                      "parent_column": "id"}}},
                    {"relation": "hr.default.main.people",
                     "rule": {"sql": "salary < :cap"}},
                ],
            },
            "secretive": {
                "grants": [{"path": "*", "privileges": ["query"],
                            "columns": {"include": ["id", "ssn"], "allow_restricted_tags": ["secret"]}}],
                "row_filters": [{"relation": "*", "rule": {"deny_all": True}}],
            },
            "needs_attr": {
                "grants": [{"path": "*", "privileges": ["query"]}],
                "row_filters": [{"relation": "*", "rule": {"attribute_equals": {"column": "grp", "attribute": "team"}}}],
            },
        },
        "principals": [
            {"subject": "ana", "roles": ["r", "secretive", "needs_attr"], "groups": ["blue"],
             "attributes": {"cap": "2000"}},
        ],
    }  # fmt: skip
    config = _project(tmp_path, policies)
    oracle = PolicyOracle(config, tmp_path / "oracle")
    ana: PrincipalBinding = config.policies.principals[0]

    def rows(role: str, sql: str) -> list[tuple[object, ...]]:
        run = oracle.run(role, ana, "hr", sql)
        assert run.error is None, run.error
        return run.rows

    # teams: owner = 'ana' OR grp IN ('blue') -> teams 1 and 2; owner masked to NULL
    assert rows("r", "SELECT id, owner FROM teams ORDER BY id") == [(1, None), (2, None)]
    # people: via teams (1, 2) AND salary < '2000' -> A (1050) and D (30); B is 2500
    people = rows("r", "SELECT * FROM people ORDER BY id")
    cols = [r[1] for r in rows("r", "PRAGMA table_info(people)")]
    assert cols == ["id", "team_id", "name", "salary", "phone"]  # ssn hidden, note excluded
    assert [p[0] for p in people] == [1, 4]
    assert people[0][2] == hashlib.sha256(b"A").hexdigest()
    assert [p[3] for p in people] == [1000, 0]  # banded
    assert [normalize_value(p[4]) for p in people] == ["***01", "***04"]
    # badges: via people -> via teams, evaluated on raw parents
    assert rows("r", "SELECT person_id FROM badges ORDER BY 1") == [(1,), (4,)]
    # required relation without a rule for the role: left out
    assert "hr.default.main.audit" in oracle.fixture("r", ana).excluded

    assert rows("secretive", "SELECT * FROM people") == []  # deny_all
    assert [r[1] for r in rows("secretive", "PRAGMA table_info(people)")] == ["id", "ssn"]

    fixture = oracle.fixture("needs_attr", ana)
    assert set(fixture.excluded.values()) == {"attribute 'team' missing"}
