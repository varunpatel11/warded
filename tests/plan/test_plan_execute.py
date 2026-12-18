"""WP-5: planner + executor + shaper end to end on tiny SQLite and DuckDB files.

Governed queries are built by hand (tests may call ``seal_governed``) so each planning
rule is pinned down exactly; everything after govern is the real code: WP-2 rendering
and pagination, WP-1's read-only connectors (wrapped only to record the SQL they are
sent), the executor, the federation engine and the shaper.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from pathlib import Path

import duckdb
import pytest
import sqlglot
from pydantic import JsonValue
from sqlglot import exp

from support.demo_catalog import FakeCatalog
from warded.config.models import DuckDBSource, FederationConfig, LimitsConfig, SqliteSource
from warded.connectors import create_connector
from warded.context import CallContext
from warded.cursor import HmacCursorCodec
from warded.errors import ErrorCode, WardedError
from warded.exec import ExecutorImpl, shape_result
from warded.exec.cache import TtlCache
from warded.interfaces import Connector
from warded.ir import (
    BoundQuery,
    FetchResult,
    GovernedQuery,
    GovernedScan,
    IntrospectionScope,
    MaskApplied,
    OutputColumn,
    PageSpec,
    Plan,
    RowRuleApplied,
    ScanPolicy,
    ScanRef,
    SourceSnapshot,
    make_scan_ref,
    scan_table_name,
    seal_governed,
    verify_seal,
)
from warded.plan import PlannerImpl
from warded.results import QueryResult
from warded.sql.scoping import reserved_cte_name
from warded.types import Address, ColumnInfo, DataType, MaskKind, QueryMode, SourceType

Ctx = Callable[..., CallContext]

ORDERS = Address("shop", "default", "main", "orders")
CUSTOMERS = Address("shop", "default", "main", "customers")
ATTR = Address("marketing", "default", "main", "attributed_orders")
CAMPAIGNS = Address("marketing", "default", "main", "campaigns")

ORDER_ROWS = [
    (1, 10, "completed"),
    (2, 10, "shipped"),
    (3, 11, "completed"),
    (4, 12, "cancelled"),
    (5, 12, "completed"),
    (6, 13, "completed"),
    (7, 13, "shipped"),
]
CUSTOMER_ROWS = [
    (10, "a@example.org", "EMEA"),
    (11, "b@example.org", "AMER"),
    (12, "c@example.org", "EMEA"),
    (13, "d@example.org", "APAC"),
]
ATTR_ROWS = [(1, 1), (3, 1), (5, 2), (6, 1), (99, 2)]
CAMPAIGN_ROWS = [(1, "EMEA", "search"), (2, "AMER", "social")]


# --------------------------------------------------------------------------- fixtures


class _Conn:
    """WP-1's real connector for one database file, recording every statement sent."""

    def __init__(self, connector: Connector, path: Path) -> None:
        self._inner = connector
        self.path = path
        self.calls: list[str] = []

    @property
    def name(self) -> str:
        return self._inner.name

    @property
    def source_type(self) -> SourceType:
        return self._inner.source_type

    @property
    def dialect(self) -> str:
        return self._inner.dialect

    def introspect(self, scope: IntrospectionScope) -> SourceSnapshot:
        return self._inner.introspect(scope)

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        assert timeout_s > 0
        self.calls.append(sql)
        return self._inner.execute(sql, max_rows=max_rows, timeout_s=timeout_s)

    def ping(self) -> None:
        self._inner.ping()

    def close(self) -> None:
        self._inner.close()


@pytest.fixture(scope="module")
def dbs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    root = tmp_path_factory.mktemp("wp5")
    shop = root / "shop.sqlite"
    con = sqlite3.connect(shop)
    con.execute("CREATE TABLE orders (id INTEGER, customer_id INTEGER, status TEXT)")
    con.execute("CREATE TABLE customers (id INTEGER, email TEXT, region TEXT)")
    con.executemany("INSERT INTO orders VALUES (?, ?, ?)", ORDER_ROWS)
    con.executemany("INSERT INTO customers VALUES (?, ?, ?)", CUSTOMER_ROWS)
    con.commit()
    con.close()
    marketing = root / "marketing.duckdb"
    dcon = duckdb.connect(str(marketing))
    dcon.execute("CREATE TABLE attributed_orders (order_id INTEGER, campaign_id INTEGER)")
    dcon.execute("CREATE TABLE campaigns (id INTEGER, region VARCHAR, channel VARCHAR)")
    dcon.executemany("INSERT INTO attributed_orders VALUES (?, ?)", ATTR_ROWS)
    dcon.executemany("INSERT INTO campaigns VALUES (?, ?, ?)", CAMPAIGN_ROWS)
    dcon.close()
    return {"shop": shop, "marketing": marketing}


@pytest.fixture
def conns(dbs: dict[str, Path]) -> Iterator[dict[str, _Conn]]:
    limits = LimitsConfig()
    shop = SqliteSource(name="shop", type="sqlite", path=dbs["shop"].name)
    marketing = DuckDBSource(name="marketing", type="duckdb", path=dbs["marketing"].name)
    out = {
        "shop": _Conn(
            create_connector(shop, project_dir=dbs["shop"].parent, limits=limits), dbs["shop"]
        ),
        "marketing": _Conn(
            create_connector(marketing, project_dir=dbs["marketing"].parent, limits=limits),
            dbs["marketing"],
        ),
    }
    yield out
    for conn in out.values():
        conn.close()


Scan = tuple[Address, str, str]  # address, alias, governed select SQL


def _policy(
    addr: Address,
    select: exp.Select,
    *,
    masks: Mapping[str, MaskApplied] | None = None,
    rules: tuple[RowRuleApplied, ...] = (),
) -> ScanPolicy:
    visible = tuple(
        ColumnInfo(n, DataType.INTEGER if n.endswith("id") else DataType.STRING)
        for n in select.named_selects
    )
    return ScanPolicy(addr, "admin", "sql", visible, (), 0, dict(masks or {}), None, rules)


def _rename_ctes_like_the_binder(ast: exp.Expr) -> None:
    """The binder gives every CTE a reserved name and keeps the written one as the alias
    of each reference (``warded.sql.scoping``); hand-built queries do the same."""
    names = {
        cte.alias_or_name: reserved_cte_name(n)
        for n, cte in enumerate(ast.find_all(exp.CTE), start=1)
    }
    for table in list(ast.find_all(exp.Table)):
        if table.name in names and not table.args.get("db"):
            if not table.args.get("alias"):
                table.set("alias", exp.TableAlias(this=table.this.copy()))
            table.set("this", exp.to_identifier(names[table.name]))
    for cte in ast.find_all(exp.CTE):
        cte.args["alias"].set("this", exp.to_identifier(names[cte.alias_or_name]))


def governed(
    sql: str,
    scans: Mapping[str, Scan],
    *,
    output: tuple[OutputColumn, ...] = (),
    masks: Mapping[str, Mapping[str, MaskApplied]] | None = None,
    rules: Mapping[str, tuple[RowRuleApplied, ...]] | None = None,
    pinned: str | None = None,
) -> GovernedQuery:
    ast = sqlglot.parse_one(sql, read="duckdb")
    for table in list(ast.find_all(exp.Table)):
        if table.name in scans and not table.args.get("db"):
            table.replace(make_scan_ref(table.name, scans[table.name][1]))
    _rename_ctes_like_the_binder(ast)
    assert isinstance(ast, exp.Query)
    gscans: dict[str, GovernedScan] = {}
    for sid, (addr, _, gsql) in scans.items():
        select = sqlglot.parse_one(gsql)
        assert isinstance(select, exp.Select)
        policy = _policy(
            addr, select, masks=(masks or {}).get(sid), rules=(rules or {}).get(sid, ())
        )
        gscans[sid] = GovernedScan(sid, addr, addr.source, select, policy)
    refs = {sid: ScanRef(sid, addr, alias) for sid, (addr, alias, _) in scans.items()}
    has_order = ast.args.get("order") is not None
    bound = BoundQuery(
        QueryMode.SQL, ast, "duckdb", refs, (), pinned_source=pinned, has_order_by=has_order
    )
    return GovernedQuery(bound, ast, gscans, output, seal_governed(ast, gscans))


def planner(
    *,
    fragment_max_rows: int = 100_000,
    max_rows: int = 1000,
    federation: bool = True,
    allow: Mapping[str, bool] | None = None,
    dialects: Mapping[str, str] | None = None,
) -> PlannerImpl:
    return PlannerImpl(
        FakeCatalog(),
        limits=LimitsConfig(
            max_rows=max_rows,
            max_page_size=min(1000, max_rows),
            default_page_size=min(100, max_rows),
            fragment_max_rows=fragment_max_rows,
        ),
        federation=FederationConfig(enabled=federation),
        source_dialects=dict(dialects or {"shop": "sqlite", "marketing": "duckdb"}),
        source_federation=dict(allow or {"shop": True, "marketing": True}),
    )


def executor(conns: Mapping[str, _Conn], *, cache: TtlCache | None = None) -> ExecutorImpl:
    return ExecutorImpl(
        conns,
        limits=LimitsConfig(),
        federation=FederationConfig(),
        cache=cache,
        config_version="v1",
    )


CODEC = HmacCursorCodec(b"t" * 32, ttl_s=600)


def run(
    g: GovernedQuery,
    conns: Mapping[str, _Conn],
    ctx: CallContext,
    *,
    page: PageSpec | None = None,
    p: PlannerImpl | None = None,
    request: dict[str, JsonValue] | None = None,
) -> tuple[Plan, QueryResult]:
    page = page or PageSpec(offset=0, page_size=100, max_rows=1000)
    plan = (p or planner()).plan(g, page, ctx)
    raw = executor(conns).execute(plan, ctx)
    result = shape_result(
        raw,
        plan,
        ctx,
        tool="query_sql",
        request=request or {"sql": "SELECT ..."},
        codec=CODEC,
        limits=LimitsConfig(),
        config_version="v1",
    )
    return plan, result


# --------------------------------------------------------------------------- single source


def test_single_source_pages_through_with_signed_cursors(
    conns: dict[str, _Conn], make_ctx: Ctx
) -> None:
    g = governed(
        "SELECT o.id FROM s1 ORDER BY o.id",
        {"s1": (ORDERS, "o", "SELECT id, customer_id, status FROM main.orders")},
        output=(OutputColumn("id", DataType.INTEGER),),
    )
    ctx = make_ctx("ana", tool="query_sql")
    seen: list[JsonValue] = []
    offset, pages = 0, 0
    while True:
        _, result = run(g, conns, ctx, page=PageSpec(offset=offset, page_size=3, max_rows=1000))
        pages += 1
        seen += [r[0] for r in result.rows]
        assert result.columns[0].name == "id" and result.columns[0].type is DataType.INTEGER
        if not result.page.has_more:
            assert result.page.next_cursor is None and result.page.total_rows == 7
            break
        assert result.page.next_cursor and result.annotations.unordered_pagination is False
        assert result.next_steps[0].arguments["cursor"] == result.page.next_cursor
        payload = CODEC.decode(
            result.page.next_cursor, tool="query_sql", subject="ana", role="analyst",
            config_version="v1",
        )  # fmt: skip
        offset = payload.offset
    assert seen == [1, 2, 3, 4, 5, 6, 7] and pages == 3
    assert all(scan_table_name("s1") not in sql for sql in conns["shop"].calls)


def test_max_rows_truncates_without_a_cursor(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id FROM s1 ORDER BY o.id",
        {"s1": (ORDERS, "o", "SELECT id FROM main.orders")},
    )
    ctx = make_ctx("ana", tool="query_sql")
    p = planner(max_rows=5)
    _, first = run(g, conns, ctx, p=p, page=PageSpec(offset=0, page_size=3, max_rows=5))
    assert first.page.has_more and not first.annotations.truncated
    _, last = run(g, conns, ctx, p=p, page=PageSpec(offset=3, page_size=3, max_rows=5))
    assert [r[0] for r in last.rows] == [4, 5]
    assert last.annotations.truncated and last.annotations.truncated_reason == "max_rows"
    assert last.page.next_cursor is None and not last.page.has_more
    assert last.page.total_rows is None and last.annotations.max_rows == 5
    assert any("max_rows" in w for w in last.annotations.warnings)


def test_user_limit_is_not_truncation(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id FROM s1 ORDER BY o.id LIMIT 2",
        {"s1": (ORDERS, "o", "SELECT id FROM main.orders")},
    )
    ctx = make_ctx("ana")
    _, result = run(
        g, conns, ctx, page=PageSpec(offset=0, page_size=100, max_rows=1000, user_limit=2)
    )
    assert [r[0] for r in result.rows] == [1, 2]
    assert not result.annotations.truncated and result.page.total_rows == 2


def test_planning_never_mutates_the_governed_query(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id, a.campaign_id FROM s1 JOIN s2 ON o.id = a.order_id WHERE o.status = 'completed'",
        {
            "s1": (ORDERS, "o", "SELECT id, status FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id, campaign_id FROM main.attributed_orders"),
        },
    )
    before = (g.ast.sql(), {k: s.select.sql() for k, s in g.scans.items()})
    planner().plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    verify_seal(g)
    assert before == (g.ast.sql(), {k: s.select.sql() for k, s in g.scans.items()})


def test_restricted_sqlite_scans_are_read_without_indexes(make_ctx: Ctx) -> None:
    """A covering SQLite index on a masked column would order rows by raw values."""
    mask = {"s1": {"email": MaskApplied("email", MaskKind.REDACT, "pii_redacted")}}
    scans: dict[str, Scan] = {
        "s1": (CUSTOMERS, "c", "SELECT id, '***' AS email FROM main.customers AS __warded_t"),
        "s2": (ORDERS, "o", "SELECT id, customer_id FROM main.orders AS __warded_t"),
    }
    g = governed(
        "SELECT c.id FROM s1 JOIN s2 ON o.customer_id = c.id ORDER BY c.email", scans, masks=mask
    )
    (fragment,) = planner().plan(g, PageSpec(0, 100, 1000), make_ctx("ana")).fragments
    assert "main.customers AS __warded_t NOT INDEXED" in fragment.sql
    assert "main.orders AS __warded_t NOT INDEXED" not in fragment.sql  # nothing restricted
    verify_seal(g)  # the hint is applied to copies; the governed query is unchanged
    duck = governed(
        "SELECT c.id FROM s1 ORDER BY c.id",
        {"s1": (CAMPAIGNS, "c", "SELECT id, '***' AS region FROM main.campaigns")},
        masks={"s1": {"region": MaskApplied("region", MaskKind.REDACT, "r")}},
    )
    (dfrag,) = planner().plan(duck, PageSpec(0, 100, 1000), make_ctx("ada")).fragments
    assert "NOT INDEXED" not in dfrag.sql  # DuckDB scans never order rows by an index


def test_query_without_relations_runs_in_the_hub(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed("SELECT 1 AS x", {})
    plan, result = run(g, conns, make_ctx("ada"))
    assert plan.fragments == () and plan.remainder_sql and not plan.federated
    assert result.rows == [[1]]


# --------------------------------------------------------------------------- cross source


def test_cross_source_join_pushes_filters_and_prunes_columns(
    conns: dict[str, _Conn], make_ctx: Ctx
) -> None:
    g = governed(
        "SELECT o.status, count(*) AS n FROM s1 JOIN s2 ON o.id = a.order_id"
        " WHERE o.status = 'completed' AND a.campaign_id = 1 GROUP BY o.status ORDER BY o.status",
        {
            "s1": (ORDERS, "o", "SELECT id, customer_id, status FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id, campaign_id FROM main.attributed_orders"),
        },
    )
    plan, result = run(g, conns, make_ctx("ada"))
    shop = next(f for f in plan.fragments if f.source == "shop")
    mkt = next(f for f in plan.fragments if f.source == "marketing")
    assert "'completed'" in shop.sql and "customer_id" not in shop.sql.split("FROM")[0]
    assert "campaign_id" in mkt.sql and "= 1" in mkt.sql
    assert set(shop.columns) == {"id", "status"}
    assert result.rows == [["completed", 3]]  # orders 1, 3, 6
    assert result.annotations.federated and result.annotations.sources == ["marketing", "shop"]
    assert not any(f.final for f in plan.fragments)


def test_null_supplying_side_of_outer_join_is_not_filtered_early(
    conns: dict[str, _Conn], make_ctx: Ctx
) -> None:
    g = governed(
        "SELECT o.id FROM s1 LEFT JOIN s2 ON o.id = a.order_id WHERE a.order_id IS NULL ORDER BY o.id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    plan, result = run(g, conns, make_ctx("ada"))
    mkt = next(f for f in plan.fragments if f.source == "marketing")
    assert "IS NULL" not in mkt.sql.upper()
    assert [r[0] for r in result.rows] == [2, 4, 7]


def test_masks_and_row_rules_survive_the_split(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    rule = RowRuleApplied("emea_only", "region = 'EMEA'", True)
    g = governed(
        "SELECT c.id, c.email, a.campaign_id FROM s1 JOIN s2 ON c.id = a.order_id"
        " WHERE c.email LIKE 'a%' OR c.email = '***' ORDER BY c.id",
        {
            "s1": (
                CUSTOMERS,
                "c",
                "SELECT id, '***' AS email, region FROM main.customers WHERE region = 'EMEA'",
            ),
            "s2": (ATTR, "a", "SELECT order_id, campaign_id FROM main.attributed_orders"),
        },
        output=(
            OutputColumn("id", DataType.INTEGER),
            OutputColumn("email", DataType.STRING, masked=True),
            OutputColumn("campaign_id", DataType.INTEGER),
        ),
        masks={"s1": {"email": MaskApplied("email", MaskKind.REDACT, "pii_redacted")}},
        rules={"s1": (rule,)},
    )
    plan, result = run(g, conns, make_ctx("ada"))
    shop = next(f for f in plan.fragments if f.source == "shop")
    assert "'***' AS email" in shop.sql and "region = 'EMEA'" in shop.sql
    assert "a@example.org" not in str(result.rows)
    assert result.annotations.masked_columns == ["email"]
    assert result.annotations.filtered and result.annotations.row_rules_applied == ["emea_only"]
    # The fragment itself only ever yields masked, EMEA-filtered customer rows.
    with closing(sqlite3.connect(f"file:{conns['shop'].path}?mode=ro", uri=True)) as con:
        shop_rows = con.execute(shop.sql).fetchall()
    assert sorted(r[0] for r in shop_rows) == [10, 12] and {r[1] for r in shop_rows} == {"***"}


def test_single_source_ctes_become_whole_fragments(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "WITH l1 AS (SELECT o.status AS k, count(*) AS n1 FROM s1 GROUP BY o.status),"
        " l2 AS (SELECT 'completed' AS k, count(*) AS n2 FROM s2)"
        " SELECT COALESCE(l1.k, l2.k) AS k, l1.n1, l2.n2 FROM l1 FULL OUTER JOIN l2 ON l1.k = l2.k"
        " ORDER BY k",
        {
            "s1": (ORDERS, "o", "SELECT id, status FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    plan, result = run(g, conns, make_ctx("ada"))
    assert len(plan.fragments) == 2
    shop = next(f for f in plan.fragments if f.source == "shop")
    assert "GROUP BY" in shop.sql.upper() and shop.columns == ("k", "n1")
    assert result.rows == [["cancelled", 1, None], ["completed", 4, 5], ["shipped", 2, None]]


def test_cte_reading_another_cte_carries_its_dependency(
    conns: dict[str, _Conn], make_ctx: Ctx
) -> None:
    g = governed(
        "WITH base AS (SELECT o.id, o.status FROM s1 WHERE o.status <> 'cancelled'),"
        " agg AS (SELECT count(*) AS n FROM base)"
        " SELECT agg.n, m.c FROM agg CROSS JOIN (SELECT count(*) AS c FROM s2) AS m",
        {
            "s1": (ORDERS, "o", "SELECT id, status FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    plan, result = run(g, conns, make_ctx("ada"))
    shop = [f for f in plan.fragments if f.source == "shop"]
    assert len(shop) == 1 and "base" in shop[0].sql  # agg ships with base's definition
    assert result.rows == [[6, 5]]


def test_fragment_names_never_collide_with_caller_names(
    conns: dict[str, _Conn], make_ctx: Ctx
) -> None:
    g = governed(
        "WITH f1 AS (SELECT o.id FROM s1) SELECT f1.id, f2.campaign_id"
        " FROM f1 JOIN s2 ON f1.id = f2.order_id ORDER BY f1.id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "f2", "SELECT order_id, campaign_id FROM main.attributed_orders"),
        },
    )
    plan, result = run(g, conns, make_ctx("ada"))
    assert {f.fragment_id for f in plan.fragments}.isdisjoint({"f1", "f2"})
    assert result.rows == [[1, 1], [3, 1], [5, 2], [6, 1]]


def test_fragment_over_cap_names_the_fragment(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id FROM s1 JOIN s2 ON o.id = a.order_id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    plan = planner(fragment_max_rows=2).plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    assert all(f.row_cap == 2 for f in plan.fragments)
    with pytest.raises(WardedError) as exc:
        executor(conns).execute(plan, make_ctx("ada"))
    assert exc.value.code is ErrorCode.FRAGMENT_TOO_LARGE
    assert exc.value.details["fragment"] in {f.fragment_id for f in plan.fragments}
    assert exc.value.details["source"] in {"shop", "marketing"}


def test_source_that_opts_out_of_federation(make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id FROM s1 JOIN s2 ON o.id = a.order_id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    p = planner(allow={"shop": True, "marketing": False})
    with pytest.raises(WardedError) as exc:
        p.plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    assert exc.value.code is ErrorCode.CROSS_SOURCE_DENIED
    assert exc.value.details["refused"] == ["marketing"]


def test_full_join_on_a_source_without_it_moves_to_the_hub(make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id, c.id AS cid FROM s1 FULL OUTER JOIN s3 ON o.customer_id = c.id",
        {
            "s1": (ORDERS, "o", "SELECT id, customer_id FROM main.orders"),
            "s3": (CUSTOMERS, "c", "SELECT id FROM main.customers"),
        },
    )
    dialects = {"shop": "mysql", "marketing": "duckdb"}
    plan = planner(dialects=dialects).plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    assert plan.federated and len(plan.fragments) == 2 and plan.remainder_sql
    assert any("FULL OUTER JOIN" in w for w in plan.warnings)
    with pytest.raises(WardedError) as exc:
        planner(dialects=dialects, federation=False).plan(
            g, PageSpec(0, 100, 1000), make_ctx("ada")
        )
    assert exc.value.code is ErrorCode.UNSUPPORTED_SQL


def test_cache_serves_repeated_fragments(conns: dict[str, _Conn], make_ctx: Ctx) -> None:
    g = governed(
        "SELECT o.id FROM s1 JOIN s2 ON o.id = a.order_id ORDER BY o.id",
        {
            "s1": (ORDERS, "o", "SELECT id FROM main.orders"),
            "s2": (ATTR, "a", "SELECT order_id FROM main.attributed_orders"),
        },
    )
    ctx = make_ctx("ada")
    ex = executor(conns, cache=TtlCache(ttl_s=60, max_entry_bytes=100_000))
    plan = planner().plan(g, PageSpec(0, 100, 1000), ctx)
    first = ex.execute(plan, ctx)
    calls = len(conns["shop"].calls) + len(conns["marketing"].calls)
    second = ex.execute(plan, ctx)
    assert not first.cached and second.cached and second.cache_age_s is not None
    assert len(conns["shop"].calls) + len(conns["marketing"].calls) == calls
    assert first.rows == second.rows == [(1,), (3,), (5,), (6,)]
    assert all(s.cached for s in second.stats)


# =========================================================================== security review


def _sealed_without_scans(sql: str) -> GovernedQuery:
    """A governed query exactly as written: no scan references, no CTE renaming."""
    ast = sqlglot.parse_one(sql, read="duckdb")
    assert isinstance(ast, exp.Query)
    bound = BoundQuery(QueryMode.SQL, ast, "duckdb", {}, (), pinned_source="marketing")
    return GovernedQuery(bound, ast, {}, (), seal_governed(ast, {}))


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM main.campaigns",  # a physical name left in the governed AST
        "SELECT * FROM (WITH __wardedcte_1 AS (SELECT 1 AS id) SELECT id FROM __wardedcte_1)"
        " AS t, __wardedcte_1",  # a name shadowed only by a CTE out of its scope
        "WITH campaigns AS (SELECT 1 AS id) SELECT id FROM campaigns",  # a written CTE name
    ],
)
def test_plan_refuses_tables_that_are_neither_scans_nor_ctes_in_scope(
    sql: str, make_ctx: Ctx
) -> None:
    """Security review F1, defence in depth behind govern: the seal proves the query is
    unchanged since govern, not that it is fully bound, so the planner checks too."""
    with pytest.raises(WardedError) as exc:
        planner().plan(_sealed_without_scans(sql), PageSpec(0, 100, 1000), make_ctx("ada"))
    assert exc.value.code is ErrorCode.INTERNAL_ERROR


def test_unpinned_sql_with_a_function_the_source_lacks_runs_in_the_hub(
    make_ctx: Ctx, conns: dict[str, _Conn]
) -> None:
    """Security review F7: unpinned SQL is checked against the DuckDB allow-list, so it
    runs whole on a SQLite source only when every function exists there."""
    g = governed(
        "SELECT regexp_extract(c.email, '@.*') AS d FROM s3 ORDER BY c.id",
        {"s3": (CUSTOMERS, "c", "SELECT id, email FROM main.customers")},
    )
    plan = planner().plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    assert plan.federated and plan.remainder_sql is not None
    assert any("regexp_extract" in w for w in plan.warnings)
    _, result = run(g, conns, make_ctx("ada"))
    assert [r[0] for r in result.rows] == ["@example.org"] * 4
    with pytest.raises(WardedError) as exc:
        planner(federation=False).plan(g, PageSpec(0, 100, 1000), make_ctx("ada"))
    assert exc.value.code is ErrorCode.FUNCTION_DENIED
    assert exc.value.details["function"] == "regexp_extract"
    operator = governed(  # SQLite's REGEXP operator needs a regexp() the app registers
        "SELECT c.id FROM s3 WHERE regexp_matches(c.email, '^a')",
        {"s3": (CUSTOMERS, "c", "SELECT id, email FROM main.customers")},
    )
    assert planner().plan(operator, PageSpec(0, 100, 1000), make_ctx("ada")).federated
    _, matched = run(operator, conns, make_ctx("ada"))
    assert [r[0] for r in matched.rows] == [10]
    portable = governed(  # functions SQLite has: the whole query still runs at the source
        "SELECT lower(c.email) AS e, length(c.email) AS n FROM s3",
        {"s3": (CUSTOMERS, "c", "SELECT id, email FROM main.customers")},
    )
    assert not planner().plan(portable, PageSpec(0, 100, 1000), make_ctx("ada")).federated
