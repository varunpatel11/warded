"""Configuration models for warded.yaml, sources.yaml, models/*.yaml and policies.yaml.

FROZEN CONTRACT. docs/DESIGN.md section 6 documents every field with full examples.

Secrets never appear in these files: connection secrets are read from environment
variables named by ``*_env`` fields, and static bearer tokens are stored as SHA-256
hashes (``token_sha256``) or read from ``token_env``.

Model files are shaped like Apache Ossie 0.3 documents (datasets, fields,
relationships, metrics, ai_context, nonportable_extensions) plus documented
extensions: ``domain``, ``owner``, ``measures``, ``dimension.time_grains``, metric
``type``/``measure``/``filter``/``numerator``/``denominator``/``time_dimension``,
``default_time_dimension`` and descriptive ``tags``. ``warded models export`` moves
the extensions into ``nonportable_extensions[vendor_name=warded]``.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, JsonValue, model_validator

from warded.types import (
    SEMANTIC_SOURCE,
    Cardinality,
    DataType,
    MaskKind,
    Privilege,
    RowSecurity,
    TimeGrain,
)

__all__ = [
    "AIContext",
    "AttributeEquals",
    "AuditConfig",
    "BigQuerySource",
    "CursorConfig",
    "DatabricksSource",
    "DatasetDef",
    "DialectExpression",
    "DimensionSpec",
    "DuckDBSource",
    "ExposeConfig",
    "Expression",
    "ExtendedMetadata",
    "FederationConfig",
    "FieldDef",
    "Grant",
    "GrantColumns",
    "GroupIn",
    "IdentityConfig",
    "LimitsConfig",
    "MaskRule",
    "MaskSpec",
    "MeasureDef",
    "MetricDef",
    "MySQLSource",
    "NonportableExtension",
    "OssieSourceRef",
    "PoliciesFile",
    "PolicyDefaults",
    "PostgresSource",
    "PrincipalBinding",
    "ProjectConfig",
    "RelationshipDef",
    "RoleDef",
    "RoleLimits",
    "RowFilter",
    "RowRuleSpec",
    "SearchConfig",
    "SemanticModelFile",
    "ServerConfig",
    "SnowflakeSource",
    "SourceConfig",
    "SourcesFile",
    "SqliteSource",
    "StaticToken",
    "SubjectEquals",
    "TrustedHeaderConfig",
    "ViaRule",
]

NAME_PATTERN = r"^[a-z][a-z0-9_]{0,62}$"
"""Source, role, model and domain names: lowercase identifiers."""


class _Cfg(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _exactly_one(model: BaseModel, keys: tuple[str, ...], what: str) -> None:
    present = [k for k in keys if getattr(model, k) is not None]
    if len(present) != 1:
        raise ValueError(f"{what} needs exactly one of {', '.join(keys)}; got {present or 'none'}")


# =========================================================================== warded.yaml


class StaticToken(_Cfg):
    """A bearer token mapped to a subject. Store the SHA-256 hex of the token, or name an
    environment variable that holds the token."""

    subject: str = Field(min_length=1)
    token_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    token_env: str | None = None

    @model_validator(mode="after")
    def _one_source(self) -> Self:
        _exactly_one(self, ("token_sha256", "token_env"), "a static token")
        return self


class TrustedHeaderConfig(_Cfg):
    """Identity from a header set by an authenticating reverse proxy. The proxy must also
    send ``X-Warded-Proxy-Secret`` equal to the value of ``shared_secret_env``."""

    enabled: bool = False
    subject_header: str = "X-Forwarded-User"
    shared_secret_env: str


class IdentityConfig(_Cfg):
    tokens: list[StaticToken] = Field(default_factory=list)
    allow_local: bool = Field(
        default=False,
        description="Allow CLI --as and MCP stdio --as. Development only; audited as 'local'.",
    )
    trusted_header: TrustedHeaderConfig | None = None


class LimitsConfig(_Cfg):
    default_page_size: int = Field(default=100, ge=1, le=1000)
    max_page_size: int = Field(default=1000, ge=1, le=1000)
    max_rows: int = Field(default=10_000, ge=1, description="Hard cap on rows across all pages.")
    max_page_bytes: int = Field(default=1_000_000, ge=10_000)
    statement_timeout_s: float = Field(default=30.0, gt=0)
    request_timeout_s: float = Field(default=60.0, gt=0)
    max_concurrent_queries: int = Field(default=8, ge=1)
    max_concurrent_per_principal: int = Field(default=4, ge=1)
    fragment_max_rows: int = Field(default=100_000, ge=1)
    max_value_bytes: int = Field(default=1_000_000, ge=1_000, description="Largest single cell.")
    cache_ttl_s: float = Field(default=0.0, ge=0, description="0 disables the fragment cache.")
    cache_max_entry_bytes: int = Field(default=5_000_000, ge=0)
    max_sql_chars: int = Field(default=100_000, ge=100)
    max_request_bytes: int | None = Field(
        default=None,
        ge=1_024,
        description="Largest HTTP request body the REST API and MCP over HTTP accept; a"
        " larger one is refused with 413 before it is read. Unset: the larger of 1 MiB and"
        " 8 x max_sql_chars.",
    )
    max_request_values: int = Field(
        default=10_000,
        ge=100,
        description="Most JSON values an HTTP request body (REST and MCP over HTTP) may"
        " hold, counted on its bytes before it is parsed: an array element counts one, an"
        " object member two (its key and its value), an empty array or object one. A body"
        " with more is refused with INVALID_REQUEST; a body without valid credentials is"
        " never parsed.",
    )
    sandbox: bool = Field(
        default=True,
        description="Run query_sql, query_semantic and explain_query in sandbox worker"
        " processes, where max_memory_mb and request_timeout_s are enforced by stopping"
        " the worker. Turn off only where the host contains the server another way.",
    )
    max_memory_mb: int = Field(
        default=1024,
        ge=256,
        description="Most resident memory a sandbox worker may use while it runs one call;"
        " above it the worker is stopped and the call fails with RESULT_TOO_LARGE. Each"
        " DuckDB database a worker opens is limited to half of it.",
    )
    max_spill_mb: int = Field(
        default=1024,
        ge=0,
        description="Most disk a sandbox worker may fill with data DuckDB spills out of"
        " memory, split evenly over the DuckDB databases it can open (each DuckDB source and"
        " one federation engine); beyond it the query fails with RESULT_TOO_LARGE. The files"
        " live in the worker's private directory under the system temporary directory, which"
        " the server removes when the worker exits or is stopped. 0 turns spilling off."
        " Without the sandbox, spilling is always off.",
    )

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if not self.default_page_size <= self.max_page_size <= self.max_rows:
            raise ValueError("need default_page_size <= max_page_size <= max_rows")
        return self

    @property
    def request_body_limit(self) -> int:
        """``max_request_bytes``, or its default: the larger of 1 MiB and 8 bytes per
        character of ``max_sql_chars`` (JSON may escape a character as ``\\uXXXX``, and
        a request can carry a cursor beside its SQL)."""
        if self.max_request_bytes is not None:
            return self.max_request_bytes
        return max(1 << 20, 8 * self.max_sql_chars)


class FederationConfig(_Cfg):
    enabled: bool = True
    memory_limit_mb: int = Field(default=512, ge=64)
    threads: int = Field(default=2, ge=1)


class AuditConfig(_Cfg):
    sink: Literal["jsonl", "stdout", "none"] = "jsonl"
    path: str = ".warded/audit.jsonl"
    redact_literals: bool = True
    include_sql: bool = True
    required: bool = Field(
        default=True, description="Fail the call when its audit record cannot be written."
    )


class ServerConfig(_Cfg):
    host: str = "127.0.0.1"
    port: int = Field(default=8790, ge=1, le=65535)
    mcp_path: str = "/mcp"
    rest_prefix: str = "/v1"
    max_connections: int = Field(
        default=64,
        ge=1,
        description="Most HTTP connections the REST API or MCP over HTTP keeps open, idle"
        " keep-alive ones included, and most requests it serves at once; beyond either a"
        " new request is answered 503 at once. Together with max_request_bytes and"
        " max_request_values it bounds the memory that request bodies can hold.",
    )


class SearchConfig(_Cfg):
    enabled: bool = True


class CursorConfig(_Cfg):
    secret_env: str | None = Field(
        default=None,
        description="Env var holding the cursor signing key. Unset: a random key per process,"
        " so cursors stop working after a restart.",
    )
    ttl_s: float = Field(default=3600.0, gt=0)


class ProjectConfig(_Cfg):
    """warded.yaml: the project entry point. Paths are relative to this file."""

    version: Literal[1] = 1
    name: str = Field(pattern=NAME_PATTERN)
    sources: str = "sources.yaml"
    models: list[str] = Field(default_factory=lambda: ["models/*.yaml"])
    policies: str = "policies.yaml"
    identity: IdentityConfig = Field(default_factory=IdentityConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    federation: FederationConfig = Field(default_factory=FederationConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    server: ServerConfig = Field(default_factory=ServerConfig)
    search: SearchConfig = Field(default_factory=SearchConfig)
    cursor: CursorConfig = Field(default_factory=CursorConfig)


# =========================================================================== sources.yaml


class ExposeConfig(_Cfg):
    """Which backend objects become relations. Unexposed objects do not exist for callers."""

    schemas: list[str] | None = Field(default=None, description="None: every non-system schema.")
    include: list[str] = Field(default_factory=lambda: ["*"], description="Globs on 'schema.name'.")
    exclude: list[str] = Field(default_factory=list)
    views: bool = Field(
        default=False,
        description="Expose backend views. Views are opaque: policies attach to the view itself.",
    )
    max_relations: int = Field(default=5_000, ge=1)


class _SourceBase(_Cfg):
    name: str = Field(pattern=NAME_PATTERN)
    description: str | None = None
    expose: ExposeConfig = Field(default_factory=ExposeConfig)
    row_security: RowSecurity = Field(
        default=RowSecurity.OPTIONAL, description="Default stance for this source's relations."
    )
    federation: bool = Field(default=True, description="May join with other sources.")
    statement_timeout_s: float | None = Field(default=None, gt=0)
    pool_size: int = Field(default=4, ge=1, le=64)

    @model_validator(mode="after")
    def _not_reserved(self) -> Self:
        if self.name == SEMANTIC_SOURCE:
            raise ValueError(f"'{SEMANTIC_SOURCE}' is reserved for curated models")
        return self


class SqliteSource(_SourceBase):
    type: Literal["sqlite"]
    path: str = Field(description="Database file, relative to warded.yaml. Opened read-only.")


class DuckDBSource(_SourceBase):
    type: Literal["duckdb"]
    path: str = Field(description="Database file, relative to warded.yaml. Opened read-only.")
    memory_limit_mb: int = Field(default=1024, ge=64)
    threads: int = Field(default=2, ge=1)


class _NetworkSqlSource(_SourceBase):
    url_env: str | None = Field(
        default=None, description="Env var with a full SQLAlchemy URL (overrides the parts)."
    )
    host: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    database: str | None = None
    user: str | None = None
    password_env: str | None = None
    options: dict[str, str] = Field(default_factory=dict, description="Extra driver options.")

    @model_validator(mode="after")
    def _url_or_parts(self) -> Self:
        if self.url_env is None and not (self.host and self.database and self.user):
            raise ValueError("give url_env, or host, database and user")
        return self


class PostgresSource(_NetworkSqlSource):
    type: Literal["postgres"]
    sslmode: str | None = None


class MySQLSource(_NetworkSqlSource):
    type: Literal["mysql"]


class SnowflakeSource(_SourceBase):
    type: Literal["snowflake"]
    account: str
    user: str
    password_env: str | None = None
    private_key_path_env: str | None = None
    warehouse: str
    database: str
    role: str | None = None
    default_schema: str = "PUBLIC"


class BigQuerySource(_SourceBase):
    type: Literal["bigquery"]
    project: str
    location: str | None = None
    credentials_path_env: str | None = None
    max_bytes_billed: int | None = Field(default=None, ge=1)


class DatabricksSource(_SourceBase):
    type: Literal["databricks"]
    server_hostname: str
    http_path: str
    access_token_env: str
    catalog: str
    default_schema: str = "default"


SourceConfig = Annotated[
    SqliteSource
    | DuckDBSource
    | PostgresSource
    | MySQLSource
    | SnowflakeSource
    | BigQuerySource
    | DatabricksSource,
    Field(discriminator="type"),
]


class SourcesFile(_Cfg):
    version: Literal[1] = 1
    sources: list[SourceConfig] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [s.name for s in self.sources]
        dupes = sorted({n for n in names if names.count(n) > 1})
        if dupes:
            raise ValueError(f"duplicate source names: {dupes}")
        return self


# =========================================================================== models/*.yaml


class DialectExpression(_Cfg):
    dialect: str = Field(description="SQLGlot dialect name, e.g. 'sqlite', 'snowflake'.")
    expression: str


class Expression(_Cfg):
    """Ossie expression. A plain string is shorthand for ``{sql: <string>}``."""

    sql: str | None = Field(default=None, description="Portable SQL, canonical (DuckDB) dialect.")
    nonportable_dialects: list[DialectExpression] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, data: Any) -> Any:
        return {"sql": data} if isinstance(data, str) else data

    @model_validator(mode="after")
    def _non_empty(self) -> Self:
        if self.sql is None and not self.nonportable_dialects:
            raise ValueError("an expression needs 'sql' or 'nonportable_dialects'")
        return self


class AIContext(_Cfg):
    """Ossie ai_context. A plain string is shorthand for ``{instructions: <string>}``."""

    instructions: str | None = None
    synonyms: list[str] = Field(default_factory=list)
    examples: list[str] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _shorthand(cls, data: Any) -> Any:
        return {"instructions": data} if isinstance(data, str) else data


class NonportableExtension(_Cfg):
    vendor_name: str
    data: dict[str, JsonValue] = Field(default_factory=dict)


class ExtendedMetadata(_Cfg):
    """Ossie extended_metadata (does not change results)."""

    group_labels: list[str] = Field(default_factory=list)
    hidden: bool = False
    desired_direction: Literal["higher_is_better", "lower_is_better", "neutral"] | None = None
    default_aggregation: (
        Literal[
            "sum",
            "avg",
            "min",
            "max",
            "count",
            "count_distinct",
            "median",
            "stddev",
            "variance",
            "none",
        ]
        | None
    ) = None
    default_time_granularity: Literal["day", "week", "month", "quarter", "year", "auto"] | None = (
        None
    )


class DimensionSpec(_Cfg):
    is_time: bool | None = Field(
        default=None, description="Ossie: defaults to true for Date/Time/DateTime(Tz) fields."
    )
    time_grains: list[TimeGrain] | None = Field(
        default=None, description="Extension. Grains allowed for this time field; default: all."
    )


class FieldDef(_Cfg):
    name: str
    expression: Expression | None = Field(
        default=None, description="Defaults to the physical column with the field's name."
    )
    dimension: DimensionSpec | None = None
    label: str | None = None
    display_name: str | None = None
    description: str | None = None
    datatype: DataType | None = Field(default=None, description="Defaults to the column's type.")
    ai_context: AIContext | None = None
    extended_metadata: ExtendedMetadata | None = None
    tags: list[str] = Field(
        default_factory=list,
        description="Extension, descriptive only. Governance tags live in policies.yaml.",
    )
    nonportable_extensions: list[NonportableExtension] = Field(default_factory=list)


class MeasureDef(_Cfg):
    """Extension: a named aggregate over one dataset (exported as an Ossie dataset-scoped
    metric). May reference fields of datasets reachable many-to-one as ``dataset.field``."""

    name: str
    expression: Expression = Field(description="Aggregate SQL, e.g. 'SUM(quantity * unit_price)'.")
    additive: bool | None = Field(
        default=None, description="Inferred: SUM and COUNT (not DISTINCT) are additive."
    )
    display_name: str | None = None
    description: str | None = None
    ai_context: AIContext | None = None


class OssieSourceRef(_Cfg):
    kind: Literal["table"]
    identifier: list[str] = Field(min_length=1)


class DatasetDef(_Cfg):
    name: str
    source: str | OssieSourceRef = Field(
        description="Physical relation address 'source.catalog.schema.relation', or the Ossie"
        " object form with a four-part identifier."
    )
    primary_key: list[str] = Field(default_factory=list)
    unique_keys: list[list[str]] = Field(default_factory=list)
    description: str | None = None
    ai_context: AIContext | None = None
    fields: list[FieldDef] = Field(default_factory=list)
    measures: list[MeasureDef] = Field(default_factory=list)
    metrics: list[MeasureDef] = Field(
        default_factory=list,
        description="Ossie dataset-scoped metrics; treated exactly like measures.",
    )
    default_time_dimension: str | None = None
    nonportable_extensions: list[NonportableExtension] = Field(default_factory=list)


class RelationshipDef(_Cfg):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    name: str
    from_: str = Field(alias="from", description="Dataset name on the many side for ManyToOne.")
    to: str
    from_columns: list[str] = Field(min_length=1)
    to_columns: list[str] = Field(min_length=1)
    cardinality: Cardinality = Cardinality.MANY_TO_ONE
    ai_context: AIContext | None = None
    nonportable_extensions: list[NonportableExtension] = Field(default_factory=list)

    @model_validator(mode="after")
    def _same_length(self) -> Self:
        if len(self.from_columns) != len(self.to_columns):
            raise ValueError("from_columns and to_columns need the same length")
        return self


class MetricDef(_Cfg):
    """Model-scoped metric. ``type`` is inferred when omitted: ``measure`` -> simple,
    ``numerator``/``denominator`` -> ratio, ``expression`` -> derived."""

    name: str
    type: Literal["simple", "ratio", "derived"] | None = None
    measure: str | None = Field(default=None, description="simple: 'dataset.measure'.")
    filter: str | None = Field(
        default=None,
        description="simple: SQL predicate over 'dataset.field' names, canonical dialect.",
    )
    numerator: str | None = Field(default=None, description="ratio: a metric name.")
    denominator: str | None = Field(default=None, description="ratio: a metric name.")
    expression: Expression | None = Field(
        default=None, description="derived: arithmetic over other metric names."
    )
    time_dimension: str | None = Field(
        default=None,
        description="'dataset.field'; defaults to the dataset's default_time_dimension.",
    )
    display_name: str | None = None
    description: str | None = None
    datatype: DataType | None = None
    ai_context: AIContext | None = None
    extended_metadata: ExtendedMetadata | None = None
    nonportable_extensions: list[NonportableExtension] = Field(default_factory=list)

    @property
    def resolved_type(self) -> Literal["simple", "ratio", "derived"]:
        if self.type is not None:
            return self.type
        if self.measure is not None:
            return "simple"
        if self.numerator is not None or self.denominator is not None:
            return "ratio"
        return "derived"

    @model_validator(mode="after")
    def _shape(self) -> Self:
        t = self.resolved_type
        if t == "simple" and (self.measure is None or self.numerator or self.expression):
            raise ValueError("a simple metric needs 'measure' only (plus optional 'filter')")
        if t == "ratio" and not (self.numerator and self.denominator):
            raise ValueError("a ratio metric needs 'numerator' and 'denominator'")
        if t == "derived" and self.expression is None:
            raise ValueError("a derived metric needs 'expression'")
        if t != "simple" and self.filter is not None:
            raise ValueError("'filter' applies to simple metrics only")
        return self


class SemanticModelFile(_Cfg):
    """One semantic model (one data product) per file."""

    version: Literal[1] = 1
    name: str = Field(pattern=NAME_PATTERN)
    domain: str = Field(default="default", pattern=NAME_PATTERN)
    description: str | None = None
    owner: str | None = None
    ai_context: AIContext | None = None
    datasets: list[DatasetDef] = Field(min_length=1)
    relationships: list[RelationshipDef] = Field(default_factory=list)
    metrics: list[MetricDef] = Field(default_factory=list)
    nonportable_extensions: list[NonportableExtension] = Field(default_factory=list)

    @model_validator(mode="after")
    def _names(self) -> Self:
        datasets = [d.name for d in self.datasets]
        metrics = [m.name for m in self.metrics]
        for label, names in (("dataset", datasets), ("metric", metrics)):
            dupes = sorted({n for n in names if names.count(n) > 1})
            if dupes:
                raise ValueError(f"duplicate {label} names: {dupes}")
        clash = sorted(set(datasets) & set(metrics))
        if clash:
            raise ValueError(f"names used for both a dataset and a metric: {clash}")
        known = set(datasets)
        for rel in self.relationships:
            for end in (rel.from_, rel.to):
                if end not in known:
                    raise ValueError(f"relationship {rel.name!r} names unknown dataset {end!r}")
        return self


# =========================================================================== policies.yaml


class PrincipalBinding(_Cfg):
    subject: str = Field(min_length=1)
    display_name: str | None = None
    roles: list[str] = Field(default_factory=list, description="First role is the default role.")
    groups: list[str] = Field(default_factory=list)
    attributes: dict[str, str | list[str]] = Field(default_factory=dict)


class GrantColumns(_Cfg):
    include: list[str] | None = Field(default=None, description="Allow-list; None means all.")
    exclude: list[str] = Field(default_factory=list)
    allow_restricted_tags: list[str] = Field(
        default_factory=list, description="Unhide columns with these restricted tags."
    )


class Grant(_Cfg):
    """Admission for names the caller writes. The most specific grant covering an object
    decides; an empty ``privileges`` list is an explicit deny for that subtree.

    The key is ``path``, not ``on``: YAML 1.1 parsers read a bare ``on`` key as ``true``."""

    path: str = Field(
        description="'*' or a namespace path prefix, e.g. 'shop', 'semantic.default.commerce'."
    )
    privileges: list[Privilege]
    columns: GrantColumns | None = Field(
        default=None,
        description="Column rules for relations under 'path' (raw SQL columns or model fields).",
    )
    description: str | None = None


class MaskSpec(_Cfg):
    kind: MaskKind
    replacement: str = Field(default="***", description="redact and partial.")
    keep_last: int | None = Field(default=None, ge=1, le=64, description="partial.")
    width: float | None = Field(default=None, gt=0, description="band.")
    sql: str | None = Field(
        default=None, description="expression: canonical SQL using {column} for the value."
    )

    @model_validator(mode="after")
    def _params(self) -> Self:
        if self.kind == MaskKind.PARTIAL and self.keep_last is None:
            raise ValueError("a partial mask needs keep_last")
        if self.kind == MaskKind.BAND and self.width is None:
            raise ValueError("a band mask needs width")
        if self.kind == MaskKind.EXPRESSION and (self.sql is None or "{column}" not in self.sql):
            raise ValueError("an expression mask needs sql containing {column}")
        return self


class MaskRule(_Cfg):
    """Mask columns matched by address pattern or governance tag. First match wins."""

    name: str | None = None
    columns: list[str] = Field(
        default_factory=list,
        description="Five-part column patterns; '*' matches one part: '*.*.*.customers.email'.",
    )
    tags: list[str] = Field(default_factory=list)
    mask: MaskSpec

    @model_validator(mode="after")
    def _selector(self) -> Self:
        if not self.columns and not self.tags:
            raise ValueError("a mask rule needs columns or tags")
        return self


class AttributeEquals(_Cfg):
    column: str
    attribute: str = Field(description="Principal attribute; a list attribute becomes IN (...).")


class SubjectEquals(_Cfg):
    column: str


class GroupIn(_Cfg):
    column: str


class ViaRule(_Cfg):
    """Propagate a parent's row rule: rows whose key is in the parent's visible rows.
    Compiles to ``column IN (SELECT parent_column FROM <parent governed by its own rule>)``.
    Parent and child must be in the same source."""

    column: str | list[str]
    parent: str = Field(description="Parent relation address.")
    parent_column: str | list[str]


class RowRuleSpec(_Cfg):
    """Exactly one primitive or combinator. Every identity attribute a rule uses is
    required: if the caller lacks it the call is denied (ATTRIBUTE_MISSING)."""

    attribute_equals: AttributeEquals | None = None
    subject_equals: SubjectEquals | None = None
    group_in: GroupIn | None = None
    via: ViaRule | None = None
    sql: str | None = Field(
        default=None,
        description="Canonical SQL predicate; ':name' placeholders bind principal attributes,"
        " ':subject' the subject.",
    )
    allow_all: Literal[True] | None = None
    deny_all: Literal[True] | None = None
    any_of: list[RowRuleSpec] | None = None
    all_of: list[RowRuleSpec] | None = None
    use: str | None = Field(default=None, description="Name of a rule in top-level row_rules.")

    @model_validator(mode="after")
    def _one(self) -> Self:
        _exactly_one(
            self,
            (
                "attribute_equals",
                "subject_equals",
                "group_in",
                "via",
                "sql",
                "allow_all",
                "deny_all",
                "any_of",
                "all_of",
                "use",
            ),
            "a row rule",
        )
        return self


class RowFilter(_Cfg):
    name: str | None = None
    relation: str = Field(
        description="Four-part relation pattern ('*' matches one part) or '*' for all relations."
    )
    rule: RowRuleSpec


class RoleLimits(_Cfg):
    max_rows: int | None = Field(default=None, ge=1)
    statement_timeout_s: float | None = Field(default=None, gt=0)
    max_concurrent: int | None = Field(default=None, ge=1)


class RoleDef(_Cfg):
    description: str | None = None
    grants: list[Grant] = Field(default_factory=list)
    masks: list[MaskRule] = Field(default_factory=list)
    row_filters: list[RowFilter] = Field(
        default_factory=list, description="All filters matching a relation are AND-ed."
    )
    limits: RoleLimits | None = None


class PolicyDefaults(_Cfg):
    row_security: RowSecurity = RowSecurity.OPTIONAL
    restricted_tags: list[str] = Field(
        default_factory=lambda: ["secret"],
        description="Columns with these tags are hidden unless a grant unhides them.",
    )


class PoliciesFile(_Cfg):
    version: Literal[1] = 1
    defaults: PolicyDefaults = Field(default_factory=PolicyDefaults)
    column_tags: dict[str, list[str]] = Field(
        default_factory=dict, description="Five-part column pattern -> governance tags."
    )
    relation_security: dict[str, RowSecurity] = Field(
        default_factory=dict, description="Relation pattern -> row-security stance."
    )
    row_rules: dict[str, RowRuleSpec] = Field(default_factory=dict)
    roles: dict[str, RoleDef]
    principals: list[PrincipalBinding] = Field(default_factory=list)

    @model_validator(mode="after")
    def _refs(self) -> Self:
        for role in self.roles:
            if not re.fullmatch(NAME_PATTERN, role):
                raise ValueError(f"invalid role name {role!r}")
        subjects = [p.subject for p in self.principals]
        dupes = sorted({s for s in subjects if subjects.count(s) > 1})
        if dupes:
            raise ValueError(f"duplicate principal subjects: {dupes}")
        for p in self.principals:
            unknown = [r for r in p.roles if r not in self.roles]
            if unknown:
                raise ValueError(f"principal {p.subject!r} has unknown roles {unknown}")
        return self


RowRuleSpec.model_rebuild()
