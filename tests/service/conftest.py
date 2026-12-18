"""Fakes for the components ``Warded`` runs on, so WP-6 tests the call frame, audit,
cursors, admission and discovery without WP-1..WP-5. The fakes are deliberately small:
they model the demo analyst/marketing/admin roles closely enough to exercise every
branch of the service, not the real governance rules."""

from __future__ import annotations

import base64
import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import asdict
from typing import Any, Literal

import pytest
import sqlglot
from sqlglot import exp

from support.demo_catalog import FakeCatalog
from warded.audit.sinks import MemorySink
from warded.config import LoadedConfig
from warded.context import CallContext, Principal
from warded.contracts import (
    AuditGrantsRequest,
    AuditGrantsResponse,
    ColumnAccessView,
    ExplainGrantsRequest,
    GrantExplanation,
    LintFinding,
    SearchHit,
    SemanticQuerySpec,
)
from warded.errors import ErrorCode, WardedError
from warded.identity import build_resolver
from warded.interfaces import Visibility
from warded.ir import (
    BoundQuery,
    CursorPayload,
    DatasetView,
    FieldView,
    Fragment,
    FragmentStats,
    GovernedQuery,
    GovernedScan,
    MaskApplied,
    MetricView,
    ModelInfo,
    OutputColumn,
    PageSpec,
    Plan,
    RawColumn,
    RawResult,
    RequestedObject,
    RowRuleApplied,
    ScanPolicy,
    ScanRef,
    make_scan_ref,
    seal_governed,
)
from warded.results import Annotations, PageInfo, QueryResult, ResultColumn
from warded.service import Warded, WardedComponents
from warded.types import (
    Address,
    ColumnInfo,
    DataType,
    MaskKind,
    NamespacePath,
    Privilege,
    QueryMode,
    Relation,
    RelationKind,
    TimeGrain,
)

COMMERCE = ("semantic", "default", "commerce")
REVENUE = Address(*COMMERCE, "revenue")
GROSS_MARGIN = Address(*COMMERCE, "gross_margin")
ORDERS_DS = Address(*COMMERCE, "orders")
SHOP_ORDERS = Address("shop", "default", "main", "orders")

GRANTS: dict[str, list[tuple[tuple[str, ...], frozenset[Privilege]]]] = {
    "analyst": [
        (("shop",), frozenset({Privilege.DISCOVER, Privilege.QUERY})),
        (COMMERCE, frozenset({Privilege.DISCOVER, Privilege.QUERY})),
    ],
    "marketing": [
        (("marketing",), frozenset({Privilege.DISCOVER, Privilege.QUERY})),
        (COMMERCE, frozenset({Privilege.DISCOVER, Privilege.QUERY})),
        ((*COMMERCE, "gross_margin"), frozenset()),
    ],
    "admin": [((), frozenset(Privilege))],
    "guest": [(COMMERCE, frozenset({Privilege.DISCOVER}))],
}


def semantic_relations() -> list[Relation]:
    return [
        Relation(ORDERS_DS, RelationKind.MODEL, columns=(ColumnInfo("order_date", DataType.DATE),)),
        Relation(REVENUE, RelationKind.METRIC, description="Net revenue."),
        Relation(GROSS_MARGIN, RelationKind.METRIC),
    ]


class FakePolicy:
    """Longest-prefix grants; analyst masks email and denies products.unit_cost."""

    version = "fake-policy"

    def __init__(self) -> None:
        self.explained: list[ExplainGrantsRequest] = []

    def _decide(self, role: str, path: NamespacePath) -> frozenset[Privilege]:
        best: tuple[int, frozenset[Privilege]] | None = None
        for prefix, privs in GRANTS.get(role, []):
            if path.parts[: len(prefix)] == prefix and (best is None or len(prefix) > best[0]):
                best = (len(prefix), privs)
        return best[1] if best else frozenset()

    def active_role(self, principal: Principal, requested: str | None) -> str:
        if not principal.roles or (requested is not None and requested not in principal.roles):
            raise WardedError(ErrorCode.ROLE_NOT_ASSIGNED)
        return requested or principal.roles[0]

    def can(self, ctx: CallContext, path: NamespacePath, privilege: Privilege) -> bool:
        own = self._decide(ctx.role, path)
        if privilege in own or (privilege is Privilege.DISCOVER and Privilege.QUERY in own):
            return True
        if privilege is Privilege.DISCOVER:
            return any(
                prefix[: path.depth] == path.parts and len(prefix) > path.depth and privs
                for prefix, privs in GRANTS.get(ctx.role, [])
            )
        return False

    def can_query_source(self, ctx: CallContext, source: str) -> bool:
        return any(
            p[:1] == (source,) or p == ()
            for p, privs in GRANTS.get(ctx.role, [])
            if Privilege.QUERY in privs
        )

    def scan_policy(
        self, ctx: CallContext, relation: Relation, *, path: Literal["sql", "semantic"]
    ) -> ScanPolicy:
        masks: dict[str, MaskApplied] = {}
        denied: tuple[str, ...] = ()
        if ctx.role != "admin":
            if relation.column("email") is not None:
                masks["email"] = MaskApplied("email", MaskKind.REDACT, "pii_redacted")
            if path == "sql" and relation.address.relation == "products":
                denied = ("unit_cost",)
        rules: tuple[RowRuleApplied, ...] = ()
        predicate: exp.Expr | None = None
        if ctx.role == "marketing":
            rules = (RowRuleApplied("region_rule", "region = 'EMEA'", True),)
            predicate = sqlglot.parse_one("region = 'EMEA'")
        return ScanPolicy(
            address=relation.address,
            role=ctx.role,
            path=path,
            visible_columns=tuple(c for c in relation.columns if c.name not in denied),
            denied_columns=denied,
            hidden_column_count=0,
            masks=masks,
            row_predicate=predicate,
            row_rules=rules,
        )

    def govern(self, ctx: CallContext, bound: BoundQuery) -> GovernedQuery:
        catalog = FakeCatalog()
        for obj in bound.requested:
            if obj.address.is_semantic:
                if not self.can(ctx, obj.address.path, Privilege.QUERY):
                    raise WardedError(ErrorCode.RELATION_DENIED)
                continue
            policy = self.scan_policy(ctx, catalog.get(obj.address), path="sql")
            denied = obj.columns & set(policy.denied_columns)
            if denied:
                raise WardedError(ErrorCode.COLUMN_DENIED, details={"column": sorted(denied)[0]})
        scans: dict[str, GovernedScan] = {}
        masked_cols: set[str] = set()
        for scan_id, ref in bound.scans.items():
            rel = catalog.get(ref.address)
            path: Literal["sql", "semantic"] = "sql" if bound.mode is QueryMode.SQL else "semantic"
            policy = self.scan_policy(ctx, rel, path=path)
            masked_cols.update(policy.masks)
            select = exp.select(*(c.name for c in policy.visible_columns)).from_(
                exp.table_(rel.backend_name[-1], db=rel.backend_name[0])
            )
            scans[scan_id] = GovernedScan(scan_id, ref.address, ref.address.source, select, policy)
        output = tuple(
            OutputColumn(name, DataType.STRING, masked=name in masked_cols)
            for name in bound.output_names
        )
        ast = bound.ast.copy()
        return GovernedQuery(bound, ast, scans, output, seal_governed(ast, scans))

    def explain_grants(self, ctx: CallContext, request: ExplainGrantsRequest) -> GrantExplanation:
        self.explained.append(request)
        other = request.principal is not None and request.principal != ctx.subject
        if other and not self.can(ctx, NamespacePath(), Privilege.EXPLAIN_ANY):
            raise WardedError(ErrorCode.RELATION_DENIED, "explain_any required")
        columns = []
        if request.object == str(ORDERS_DS) and ctx.role == "marketing":
            columns = [ColumnAccessView(name="order_date", access="denied")]
        return GrantExplanation(
            subject=request.principal or ctx.subject,
            role=ctx.role,
            object=request.object,
            verdict="allowed",
            summary="fake",
            columns=columns,
        )

    def audit_grants(self, ctx: CallContext, request: AuditGrantsRequest) -> AuditGrantsResponse:
        if not self.can(ctx, NamespacePath(), Privilege.AUDIT):
            raise WardedError(ErrorCode.RELATION_DENIED, "audit privilege required")
        return AuditGrantsResponse(path=request.path, entries=[])

    def lint(self) -> Sequence[LintFinding]:
        return [LintFinding(code="FAKE", severity="warning", message="fake", where="here")]


def fake_guard(sql: str, *, dialect: str, max_rows: int) -> exp.Expr:
    if ";" in sql.strip().rstrip(";"):
        raise WardedError(ErrorCode.MULTI_STATEMENT)
    if sql.lstrip().lower().startswith(("delete", "drop", "insert", "update")):
        raise WardedError(ErrorCode.WRITE_DENIED)
    return sqlglot.parse_one(sql, read=dialect)


def fake_bind(
    ast: exp.Expr,
    *,
    dialect: str,
    catalog: FakeCatalog,
    pinned_source: str | None,
    visible: Visibility,
    source_gate: Callable[[str], bool],
    input_sql: str,
) -> BoundQuery:
    tree = ast.copy()
    scans: dict[str, ScanRef] = {}
    used: dict[Address, set[str]] = {}
    columns = {c.name for c in tree.find_all(exp.Column)}
    for i, table in enumerate(list(tree.find_all(exp.Table)), start=1):
        parts = [p.name for p in table.parts]
        source = pinned_source
        if pinned_source is None and len(parts) > 1 and parts[0] in ("shop", "marketing"):
            source = parts[0]
            if not source_gate(source):
                raise WardedError(ErrorCode.CROSS_SOURCE_DENIED)
        rel = catalog.resolve(
            parts[-1], visible=visible, kinds=frozenset({RelationKind.TABLE}), source=source
        )
        if pinned_source is not None and rel.address.source != pinned_source:
            raise WardedError(ErrorCode.CROSS_SOURCE_DENIED)
        scan_id = f"s{i}"
        alias = table.alias or parts[-1]
        scans[scan_id] = ScanRef(scan_id, rel.address, alias, written_name=".".join(parts))
        used.setdefault(rel.address, set()).update(c for c in columns if rel.column(c) is not None)
        table.replace(make_scan_ref(scan_id, alias))
    assert isinstance(tree, exp.Query)
    names = tuple(s.alias_or_name for s in tree.selects)
    return BoundQuery(
        mode=QueryMode.SQL,
        ast=tree,
        dialect=dialect,
        scans=scans,
        requested=tuple(
            RequestedObject(a, RelationKind.TABLE, columns=frozenset(c)) for a, c in used.items()
        ),
        pinned_source=pinned_source,
        output_names=names,
        has_order_by=tree.args.get("order") is not None,
        input_sql=input_sql,
    )


class FakeCompiler:
    def compile(self, query: SemanticQuerySpec, *, visible: Visibility) -> BoundQuery:
        for metric in query.metrics:
            if metric not in ("revenue", "gross_margin") or not visible(
                Address(*COMMERCE, metric).path
            ):
                raise WardedError(ErrorCode.UNKNOWN_METRIC, details={"name": metric})
        ast = exp.select("revenue").from_(make_scan_ref("s1", "o"))
        return BoundQuery(
            mode=QueryMode.SEMANTIC,
            ast=ast,
            dialect="duckdb",
            scans={"s1": ScanRef("s1", SHOP_ORDERS, "o")},
            requested=tuple(
                RequestedObject(Address(*COMMERCE, m), RelationKind.METRIC) for m in query.metrics
            ),
            output_names=tuple(query.metrics),
        )


class FakePlanner:
    def plan(self, governed: GovernedQuery, page: PageSpec, ctx: CallContext) -> Plan:
        sources = sorted(governed.sources)
        fragments = tuple(
            Fragment(
                f"f{i}", s, "sqlite", f"SELECT 1 /* {s} */", 100_000, (), final=len(sources) == 1
            )
            for i, s in enumerate(sources, start=1)
        )
        return Plan(
            query_id=ctx.query_id,
            governed=governed,
            fragments=fragments,
            remainder_sql="SELECT * FROM f1, f2" if len(sources) > 1 else None,
            page=page,
            federated=len(sources) > 1,
            output=governed.output,
        )


class FakeExecutor:
    """Every query has ``total_rows`` rows; pages honour offset, page size and max_rows."""

    total_rows = 25

    def execute(self, plan: Plan, ctx: CallContext) -> RawResult:
        page = plan.page
        end = min(page.offset + page.page_size, page.max_rows, self.total_rows)
        rows = [(f"r{i}",) * max(1, len(plan.output)) for i in range(page.offset, end)]
        more_within = end < min(page.max_rows, self.total_rows)
        return RawResult(
            columns=tuple(RawColumn(o.name) for o in plan.output),
            rows=rows,
            has_more=more_within,
            truncated=end == page.max_rows and self.total_rows > page.max_rows,
            stats=(FragmentStats("f1", plan.fragments[0].source, len(rows), 1.5),),
        )


def fake_shape(
    raw: RawResult,
    plan: Plan,
    ctx: CallContext,
    *,
    tool: str,
    request: dict[str, Any],
    codec: FakeCodec,
    limits: Any,
    config_version: str,
) -> QueryResult:
    page = plan.page
    cursor = None
    if raw.has_more:
        cursor = codec.encode(
            CursorPayload(
                tool=tool,
                request=request,
                offset=page.offset + len(raw.rows),
                page_size=page.page_size,
                subject=ctx.subject,
                role=ctx.role,
                config_version=config_version,
                issued_at=0.0,
            )
        )
    return QueryResult(
        query_id=ctx.query_id,
        columns=[ResultColumn(name=o.name, type=o.data_type, masked=o.masked) for o in plan.output],
        rows=[list(r) for r in raw.rows],
        page=PageInfo(
            offset=page.offset,
            page_size=page.page_size,
            returned=len(raw.rows),
            has_more=raw.has_more,
            next_cursor=cursor,
        ),
        annotations=Annotations(
            truncated=raw.truncated,
            max_rows=page.max_rows,
            masked_columns=[o.name for o in plan.output if o.masked],
        ),
    )


class FakeCodec:
    """Unsigned JSON cursors that still check tool, subject, role and version."""

    def encode(self, payload: CursorPayload) -> str:
        return base64.urlsafe_b64encode(json.dumps(asdict(payload)).encode()).decode()

    def decode(
        self, token: str, *, tool: str, subject: str, role: str, config_version: str
    ) -> CursorPayload:
        try:
            payload = CursorPayload(**json.loads(base64.urlsafe_b64decode(token)))
        except Exception:
            raise WardedError(ErrorCode.INVALID_CURSOR) from None
        if (payload.tool, payload.subject, payload.role) != (tool, subject, role):
            raise WardedError(ErrorCode.INVALID_CURSOR)
        if payload.config_version != config_version:
            raise WardedError(ErrorCode.CURSOR_EXPIRED)
        return payload


class FakeRegistry:
    version = "fake-registry"

    def models(self) -> Sequence[ModelInfo]:
        return []

    def relations(self) -> Sequence[Relation]:
        return semantic_relations()

    def dataset(self, address: Address) -> DatasetView:
        if address != ORDERS_DS:
            raise WardedError(ErrorCode.UNKNOWN_RELATION)
        return DatasetView(
            address=ORDERS_DS,
            physical=SHOP_ORDERS,
            description="Orders.",
            primary_key=("id",),
            fields=(
                FieldView(
                    "order_date",
                    DataType.DATE,
                    "order_date",
                    is_time=True,
                    time_grains=(TimeGrain.MONTH,),
                ),
                FieldView("status", DataType.STRING, "status"),
                FieldView("secret_flag", DataType.STRING, "x", hidden=True),
            ),
            measures=(),
            relationships=(),
        )

    def metric(self, address: Address) -> MetricView:
        return MetricView(
            address=address,
            type="simple",
            expression="SUM(net)",
            datasets=(ORDERS_DS,),
            time_dimension="orders.order_date",
        )

    def dimensions_for(self, metric: Address) -> Sequence[str]:
        return ["orders.order_date", "orders.status"]


class FakeSearch:
    def search(self, query: str, *, visible: Visibility, kinds: Any, limit: int) -> list[SearchHit]:
        hits = [
            SearchHit(name=str(REVENUE), kind=RelationKind.METRIC, score=2.0, queryable=False),
            SearchHit(name=f"{ORDERS_DS}.order_date", kind="field", score=1.0, queryable=False),
            SearchHit(name=str(GROSS_MARGIN), kind=RelationKind.METRIC, score=0.5, queryable=False),
        ]
        out = []
        for h in hits:
            parts = h.name.split(".")[:4]
            if visible(NamespacePath(tuple(parts))):
                out.append(h)
        return out[:limit]


@pytest.fixture
def make_app(demo_config: LoadedConfig) -> Iterator[Callable[..., tuple[Warded, MemorySink]]]:
    built: list[Warded] = []

    def _make(*, config: LoadedConfig | None = None, **overrides: Any) -> tuple[Warded, MemorySink]:
        cfg = config or demo_config
        sink = MemorySink()
        policy = FakePolicy()
        parts = WardedComponents(
            catalog=FakeCatalog(extra=semantic_relations()),
            registry=FakeRegistry(),
            policy=policy,
            compiler=FakeCompiler(),
            planner=FakePlanner(),
            executor=FakeExecutor(),
            codec=FakeCodec(),
            resolver=build_resolver(cfg, environ={}),
            audit=sink,
            search=FakeSearch(),
            guard=fake_guard,
            bind=fake_bind,
            shape=fake_shape,
        )
        for key, value in overrides.items():
            setattr(parts, key, value)
        warded = Warded(cfg, environ={}, components=parts)
        built.append(warded)
        return warded, sink

    yield _make
    for w in built:
        w.close()
