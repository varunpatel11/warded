"""Request and response models for every tool, shared by MCP, REST and CLI.

FROZEN CONTRACT. These models *are* the tool schemas: the MCP server derives
``inputSchema``/``outputSchema`` from them and REST uses them as bodies. Field
descriptions are written for agents. Generated JSON Schemas live in docs/schemas/
and a test fails when they drift (regenerate with ``scripts/gen_schemas.py``).

Every request carries an optional ``role``: one of the caller's assigned roles to
act as for this call. Identity itself never comes from arguments.
"""

from __future__ import annotations

from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from warded.results import NextStep, QueryResult, ResultColumn
from warded.types import (
    AuthMethod,
    DataType,
    FilterOp,
    MaskKind,
    NodeType,
    Privilege,
    QueryMode,
    RelationKind,
    SortDirection,
    SourceStatus,
    SourceType,
    TimeGrain,
)

__all__ = [
    "TOOL_MODELS",
    "AccessEntry",
    "AuditGrantsRequest",
    "AuditGrantsResponse",
    "ColumnAccessView",
    "ColumnDescription",
    "DescribeRelationRequest",
    "ExplainGrantsRequest",
    "ExplainQueryRequest",
    "ExplainQueryResponse",
    "Filter",
    "FragmentView",
    "GrantExplanation",
    "GrantRef",
    "LineageView",
    "LintFinding",
    "ListNamespaceRequest",
    "ListNamespaceResponse",
    "MeasureDescription",
    "MetricDescription",
    "NamespaceEntry",
    "OrderBy",
    "QueryResult",
    "QuerySemanticRequest",
    "QuerySqlRequest",
    "RelationDescription",
    "RelationshipDescription",
    "RowRuleView",
    "ScanPolicyView",
    "SearchGlossaryRequest",
    "SearchGlossaryResponse",
    "SearchHit",
    "SemanticQuerySpec",
    "Verdict",
    "WhoAmIRequest",
    "WhoAmIResponse",
]

MAX_SQL_CHARS = 100_000
MAX_PAGE_SIZE = 1_000

_ROLE = Field(
    default=None,
    description="Act as this one of your assigned roles for this call. Omit to use your"
    " default role. whoami lists your roles.",
)
_PAGE_SIZE = Field(
    default=None,
    ge=1,
    le=MAX_PAGE_SIZE,
    description="Rows per page. Omit for the server default (usually 100).",
)
_CURSOR = Field(
    default=None,
    description="next_cursor from a previous page of this same call. When set, the other"
    " query arguments may be omitted; if given they must match the original call.",
)


class _Request(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class _Response(BaseModel):
    model_config = ConfigDict(frozen=True)


# =========================================================================== whoami


class WhoAmIRequest(_Request):
    """Show who you are, your roles and the attributes row rules use."""

    role: str | None = _ROLE


class WhoAmIResponse(_Response):
    subject: str
    display_name: str | None = None
    roles: list[str]
    active_role: str
    auth_method: AuthMethod
    groups: list[str] = Field(default_factory=list)
    attributes: dict[str, str | list[str]] = Field(
        default_factory=dict, description="Your identity attributes; row rules filter on these."
    )
    next_steps: list[NextStep] = Field(default_factory=list)


# =========================================================================== discovery


class ListNamespaceRequest(_Request):
    """List the children of a namespace node: sources, then catalogs, schemas, relations."""

    path: str = Field(
        default="",
        description="'' for sources; 'shop' for its catalogs; 'shop.default' for schemas;"
        " 'shop.default.main' for relations. Curated models and metrics live under 'semantic'.",
    )
    kind: RelationKind | None = Field(
        default=None, description="At relation level, keep only this kind."
    )
    search: str | None = Field(
        default=None,
        max_length=200,
        description="Case-insensitive substring filter on child names and descriptions.",
    )
    page_size: int | None = Field(default=None, ge=1, le=500)
    cursor: str | None = None
    role: str | None = _ROLE


class NamespaceEntry(_Response):
    name: str
    path: str = Field(
        description="Full dotted path; pass it to list_namespace or describe_relation."
    )
    node_type: NodeType
    kind: RelationKind | None = Field(default=None, description="Set for relations.")
    description: str | None = None
    queryable: bool = Field(description="False when you can see the object but not query it.")
    source_type: SourceType | None = Field(default=None, description="Set for sources.")
    status: SourceStatus | None = Field(default=None, description="Set for sources.")
    truncated: bool = Field(
        default=False,
        description="Set for sources: the source has more relations than expose.max_relations,"
        " so its listing is incomplete.",
    )


class ListNamespaceResponse(_Response):
    path: str
    entries: list[NamespaceEntry]
    total: int = Field(description="Children visible to you at this path, after filters.")
    next_cursor: str | None = None
    next_steps: list[NextStep] = Field(default_factory=list)


class DescribeRelationRequest(_Request):
    """Describe one table, view, model or metric: columns, types, your access, how to query it."""

    name: str = Field(
        min_length=1,
        max_length=1000,
        description="Full address (e.g. 'shop.default.main.orders',"
        " 'semantic.default.retail.revenue')"
        " or a short name that matches exactly one visible object.",
    )
    detail: Literal["concise", "detailed"] = Field(
        default="concise", description="'detailed' adds tags, lineage hints and rule names."
    )
    role: str | None = _ROLE


class ColumnDescription(_Response):
    name: str
    type: DataType
    native_type: str | None = None
    description: str | None = None
    nullable: bool = True
    access: Literal["clear", "masked", "denied"] = Field(
        description="'denied' columns are listed so you know not to ask for them; they are"
        " left out of SELECT * for you."
    )
    mask: MaskKind | None = None
    is_time: bool = False
    time_grains: list[TimeGrain] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list, description="Detailed view only.")


class RelationshipDescription(_Response):
    name: str
    to: str
    cardinality: str
    on: str = Field(description="Join condition, e.g. 'orders.customer_id = customers.id'.")


class MeasureDescription(_Response):
    name: str
    expression: str
    additive: bool
    description: str | None = None


class MetricDescription(_Response):
    type: Literal["simple", "ratio", "derived"]
    expression: str = Field(description="Human-readable definition.")
    datasets: list[str] = Field(description="Datasets the metric aggregates.")
    inputs: list[str] = Field(
        default_factory=list, description="Metrics a ratio/derived metric uses."
    )
    dimensions: list[str] = Field(
        description="Dimensions you may group or filter this metric by, as 'dataset.field'."
    )
    time_dimensions: list[str] = Field(default_factory=list)
    time_grains: list[TimeGrain] = Field(default_factory=list)


class RelationDescription(_Response):
    address: str
    kind: RelationKind
    description: str | None = None
    owner: str | None = None
    source_type: SourceType | None = None
    queryable: bool
    columns: list[ColumnDescription] = Field(
        default_factory=list, description="Columns, or a dataset's fields. Empty for metrics."
    )
    hidden_column_count: int = Field(
        default=0, description="Columns that exist but are hidden from you by policy."
    )
    row_filtered: bool = Field(
        default=False, description="A row rule restricts which rows you see here."
    )
    row_rules: list[str] = Field(default_factory=list, description="Detailed view only.")
    primary_key: list[str] = Field(default_factory=list)
    relationships: list[RelationshipDescription] = Field(default_factory=list)
    measures: list[MeasureDescription] = Field(default_factory=list)
    metric: MetricDescription | None = None
    synonyms: list[str] = Field(default_factory=list)
    instructions: str | None = Field(
        default=None, description="Model author's guidance for agents."
    )
    next_steps: list[NextStep] = Field(default_factory=list)


class SearchGlossaryRequest(_Request):
    """Rank models, metrics, tables and fields by relevance to a phrase (BM25)."""

    query: str = Field(min_length=1, max_length=500)
    kinds: list[RelationKind | Literal["field"]] | None = Field(
        default=None, description="Restrict to these kinds; 'field' means model fields."
    )
    limit: int = Field(default=10, ge=1, le=50)
    role: str | None = _ROLE


class SearchHit(_Response):
    name: str = Field(description="Address of the object, or 'address.field' for a field.")
    kind: RelationKind | Literal["field"]
    score: float
    snippet: str | None = None
    queryable: bool


class SearchGlossaryResponse(_Response):
    hits: list[SearchHit]
    next_steps: list[NextStep] = Field(default_factory=list)


# =========================================================================== semantic query


class Filter(_Request):
    """One condition on a dimension. Conditions are AND-ed. Your role's row rules always
    apply as well, so a filter can only narrow what you see."""

    field: str = Field(description="Dimension as 'dataset.field', e.g. 'orders.order_date'.")
    op: FilterOp
    value: JsonValue = Field(
        default=None,
        description="Scalar for comparisons and like; [low, high] for between (inclusive);"
        " a non-empty list for in/not_in; omit for is_null/is_not_null.",
    )

    @model_validator(mode="after")
    def _check_value_shape(self) -> Self:
        v = self.value
        if self.op in (FilterOp.IS_NULL, FilterOp.IS_NOT_NULL):
            if v is not None:
                raise ValueError(f"'{self.op}' takes no value")
        elif self.op == FilterOp.BETWEEN:
            if not (isinstance(v, list) and len(v) == 2):
                raise ValueError("'between' takes [low, high]")
        elif self.op in (FilterOp.IN, FilterOp.NOT_IN):
            if not (isinstance(v, list) and v):
                raise ValueError(f"'{self.op}' takes a non-empty list")
        elif v is None or isinstance(v, (list, dict)):
            raise ValueError(f"'{self.op}' takes one scalar value")
        return self


class OrderBy(_Request):
    field: str = Field(
        description="A requested metric name or dimension, as written in the request."
    )
    direction: SortDirection = SortDirection.ASC


class SemanticQuerySpec(_Request):
    """Metrics sliced by dimensions. All metrics must come from one semantic model."""

    metrics: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Metric names, e.g. ['revenue', 'order_count']. Required unless 'cursor'"
        " is set.",
    )
    dimensions: list[str] = Field(
        default_factory=list,
        max_length=20,
        description="Group-by fields as 'dataset.field', e.g. ['customers.region']. A time"
        " field here is truncated to time_grain.",
    )
    filters: list[Filter] = Field(default_factory=list, max_length=50)
    time_grain: TimeGrain | None = Field(
        default=None,
        description="Truncate every time dimension to this grain (weeks start Monday).",
    )
    order_by: list[OrderBy] = Field(default_factory=list, max_length=20)
    limit: int | None = Field(
        default=None, ge=1, description="Top-N rows of the answer (not the page size)."
    )


class QuerySemanticRequest(SemanticQuerySpec):
    """Run a semantic query. Prefer this over query_sql when a metric exists."""

    page_size: int | None = _PAGE_SIZE
    cursor: str | None = _CURSOR
    role: str | None = _ROLE

    @model_validator(mode="after")
    def _metrics_or_cursor(self) -> Self:
        if not self.metrics and self.cursor is None:
            raise ValueError("give at least one metric, or a cursor")
        return self


# =========================================================================== SQL query


class QuerySqlRequest(_Request):
    """Run one read-only SELECT. With 'source', write that source's own SQL dialect and
    reach only its tables. Without it, write DuckDB SQL and name tables as 'source.table'
    or 'source.schema.table' to join across sources."""

    sql: str | None = Field(
        default=None,
        max_length=MAX_SQL_CHARS,
        description="Exactly one SELECT (WITH ... SELECT is fine). Required unless 'cursor'"
        " is set.",
    )
    source: str | None = Field(
        default=None, description="Pin the query to one source and its native dialect."
    )
    page_size: int | None = _PAGE_SIZE
    cursor: str | None = _CURSOR
    role: str | None = _ROLE

    @model_validator(mode="after")
    def _sql_or_cursor(self) -> Self:
        if self.sql is None and self.cursor is None:
            raise ValueError("give 'sql', or a cursor")
        return self


# =========================================================================== explain query


class ExplainQueryRequest(_Request):
    """Show how a query would run, without running it: generated SQL per source, the row
    rules and masks applied for your role, and column lineage. Give 'semantic' or 'sql'."""

    semantic: SemanticQuerySpec | None = None
    sql: str | None = Field(default=None, max_length=MAX_SQL_CHARS)
    source: str | None = Field(default=None, description="As in query_sql; only with 'sql'.")
    role: str | None = _ROLE

    @model_validator(mode="after")
    def _exactly_one(self) -> Self:
        if (self.semantic is None) == (self.sql is None):
            raise ValueError("give exactly one of 'semantic' or 'sql'")
        if self.source is not None and self.sql is None:
            raise ValueError("'source' applies only with 'sql'")
        return self


class FragmentView(_Response):
    id: str
    source: str
    dialect: str
    sql: str
    row_cap: int | None = Field(
        default=None, description="Rows pulled at most (cross-source only)."
    )


class ScanPolicyView(_Response):
    relation: str
    row_rules: list[str] = Field(default_factory=list)
    row_predicate: str | None = Field(default=None, description="The predicate that fires for you.")
    masked_columns: dict[str, MaskKind] = Field(default_factory=dict)
    hidden_column_count: int = 0


class LineageView(_Response):
    output: str
    inputs: list[str] = Field(
        description="Source columns as 'source.catalog.schema.relation.column'."
    )
    masked: bool = False
    transform: Literal["direct", "expression", "aggregate", "window"]


class ExplainQueryResponse(_Response):
    query_id: str
    mode: QueryMode
    sources: list[str]
    federated: bool
    input_sql: str | None = Field(
        default=None,
        description="Your SQL as the layer understood it (regenerated from the parse).",
    )
    fragments: list[FragmentView]
    remainder_sql: str | None = Field(
        default=None, description="DuckDB SQL that joins fragments, for cross-source plans."
    )
    policies: list[ScanPolicyView]
    lineage: list[LineageView]
    output_columns: list[ResultColumn]
    warnings: list[str] = Field(default_factory=list)
    next_steps: list[NextStep] = Field(default_factory=list)


# =========================================================================== explain grants

Verdict = Literal[
    "allowed",  # you can query it; no row rule narrows it
    "allowed_filtered",  # you can query it; row rules narrow the rows
    "no_rows",  # admitted, but your row rule matches nothing for you
    "discover_only",  # you can see it but not query it
    "denied",  # no grant for your role
    "not_configured",  # no role at all is granted this object
    "row_rule_missing",  # admitted, but the relation requires a row rule and you have none
    "attribute_missing",  # admitted, but a row rule needs an attribute you lack
]


class ExplainGrantsRequest(_Request):
    """Explain why you can or cannot see an object, in your own terms."""

    object: str | None = Field(
        default=None,
        description="Address or short name. Omit for a summary of your access.",
    )
    principal: str | None = Field(
        default=None,
        description="Explain for another subject instead. Needs the explain_any privilege;"
        " always audited.",
    )
    role: str | None = _ROLE


class GrantRef(_Response):
    role: str
    path: str
    privileges: list[Privilege]


class ColumnAccessView(_Response):
    name: str
    access: Literal["clear", "masked", "denied"]
    mask: MaskKind | None = None
    rule: str | None = Field(default=None, description="Grant or mask rule that decided it.")


class RowRuleView(_Response):
    name: str
    predicate: str | None = Field(default=None, description="SQL the rule adds for you.")
    tree: dict[str, JsonValue] = Field(
        default_factory=dict, description="The rule as a tree, each leaf with its value for you."
    )
    result: Literal["filter", "all_rows", "no_rows", "denied"]


class GrantExplanation(_Response):
    subject: str
    role: str
    object: str | None = None
    verdict: Verdict
    summary: str = Field(description="One sentence, in the caller's terms.")
    privilege_checked: Privilege = Privilege.QUERY
    matched_grant: GrantRef | None = None
    columns: list[ColumnAccessView] = Field(default_factory=list)
    hidden_column_count: int = 0
    row_rules: list[RowRuleView] = Field(default_factory=list)
    roles_that_allow: list[str] = Field(
        default_factory=list,
        description="Roles that could query the object. Shown only to callers with audit or"
        " explain_any.",
    )
    next_steps: list[NextStep] = Field(default_factory=list)


# =========================================================================== audit grants


class AuditGrantsRequest(_Request):
    """Who can see what under a namespace path, with risk flags. Needs the audit privilege."""

    path: str = Field(default="", description="Namespace prefix; '' for everything.")
    role: str | None = _ROLE


class LintFinding(_Response):
    code: str = Field(description="Stable lint code, e.g. 'POLICY_DANGLING_GRANT'.")
    severity: Literal["error", "warning", "info"]
    message: str
    where: str = Field(
        description="File and key path, e.g. 'policies.yaml: roles.analyst.grants[2]'."
    )


class AccessEntry(_Response):
    role: str
    path: str
    privileges: list[Privilege]
    principals: list[str] = Field(default_factory=list)
    columns_excluded: list[str] = Field(default_factory=list)
    columns_masked: dict[str, MaskKind] = Field(default_factory=dict)
    row_rules: list[str] = Field(default_factory=list)
    flags: list[
        Literal[
            "wildcard_grant",
            "allow_all_rows",
            "unmasked_tagged_column",
            "restricted_tag_allowed",
            "no_row_rule",
            "view_exposed",
        ]
    ] = Field(default_factory=list)


class AuditGrantsResponse(_Response):
    path: str
    entries: list[AccessEntry]
    findings: list[LintFinding] = Field(default_factory=list)


# =========================================================================== registry

TOOL_MODELS: dict[str, tuple[type[BaseModel], type[BaseModel]]] = {
    "whoami": (WhoAmIRequest, WhoAmIResponse),
    "list_namespace": (ListNamespaceRequest, ListNamespaceResponse),
    "describe_relation": (DescribeRelationRequest, RelationDescription),
    "search_glossary": (SearchGlossaryRequest, SearchGlossaryResponse),
    "query_semantic": (QuerySemanticRequest, QueryResult),
    "query_sql": (QuerySqlRequest, QueryResult),
    "explain_query": (ExplainQueryRequest, ExplainQueryResponse),
    "explain_grants": (ExplainGrantsRequest, GrantExplanation),
    "audit_grants": (AuditGrantsRequest, AuditGrantsResponse),
}
"""Tool name -> (input model, output model). Order is the deterministic tools/list order."""
