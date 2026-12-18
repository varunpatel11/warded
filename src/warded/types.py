"""Core value types shared by every package.

FROZEN CONTRACT. Every package depends on these types, and the JSON Schemas in
docs/schemas/ are generated from them: change them deliberately (docs/BUILD-PLAN.md).

Naming model (docs/DESIGN.md section 5):

- Every object has a four-part address ``source.catalog.schema.relation``.
- Physical sources mirror the backend. Backends with no catalog level (SQLite,
  DuckDB without ATTACH, Postgres per database, MySQL) use the catalog ``default``.
- Curated objects live under the reserved pseudo-source ``semantic``:
  ``semantic.<domain>.<model>.<dataset|metric>``.
- A part that is not a plain identifier is written in double quotes, with ``""``
  escaping a quote: ``shop.default.main."odd.name"``.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from pydantic import JsonValue

__all__ = [
    "CANONICAL_DIALECT",
    "DEFAULT_CATALOG",
    "RESERVED_PREFIX",
    "SEMANTIC_SOURCE",
    "Address",
    "AuthMethod",
    "Cardinality",
    "ColumnInfo",
    "ColumnRef",
    "DataType",
    "FilterOp",
    "JsonValue",
    "MaskKind",
    "NamespacePath",
    "NodeType",
    "Privilege",
    "QueryMode",
    "Relation",
    "RelationKind",
    "RowSecurity",
    "SortDirection",
    "SourceInfo",
    "SourceStatus",
    "SourceType",
    "Surface",
    "TimeGrain",
    "format_part",
    "split_path",
]

SEMANTIC_SOURCE: Final = "semantic"
"""Reserved pseudo-source that holds curated models and metrics."""

DEFAULT_CATALOG: Final = "default"
"""Catalog name used for backends that have no catalog level."""

CANONICAL_DIALECT: Final = "duckdb"
"""SQLGlot dialect for cross-source SQL, model expressions and the federation engine."""

RESERVED_PREFIX: Final = "__warded"
"""Identifiers starting with this prefix are reserved for generated SQL."""


# --------------------------------------------------------------------------- enums


class RelationKind(StrEnum):
    """Kind tag of a leaf in the namespace. One list and one describe call cover all kinds."""

    TABLE = "table"
    VIEW = "view"
    MODEL = "model"  # a semantic dataset over one physical relation (Ossie "dataset")
    METRIC = "metric"


class NodeType(StrEnum):
    """Level of a namespace node."""

    SOURCE = "source"
    CATALOG = "catalog"
    SCHEMA = "schema"
    RELATION = "relation"


class Privilege(StrEnum):
    """Privileges a role grant can hold. ``query`` implies ``discover``."""

    DISCOVER = "discover"  # see the object in list, describe and search
    QUERY = "query"  # read values through it
    EXPLAIN_ANY = "explain_any"  # explain grants on behalf of another principal (audited)
    AUDIT = "audit"  # read the access register (audit_grants)


class SourceType(StrEnum):
    """Backends supported by the connector layer."""

    SQLITE = "sqlite"
    DUCKDB = "duckdb"
    POSTGRES = "postgres"
    MYSQL = "mysql"
    SNOWFLAKE = "snowflake"
    BIGQUERY = "bigquery"
    DATABRICKS = "databricks"


class SourceStatus(StrEnum):
    OK = "ok"
    UNAVAILABLE = "unavailable"  # introspection failed; listed, but queries fail fast


class DataType(StrEnum):
    """Logical column types. Values match Apache Ossie ``datatype`` names."""

    STRING = "String"
    INTEGER = "Integer"
    DECIMAL = "Decimal"
    FLOAT = "Float"
    BOOLEAN = "Boolean"
    DATE = "Date"
    TIME = "Time"
    DATETIME = "DateTime"
    DATETIME_TZ = "DateTimeTz"
    OPAQUE = "Opaque"

    @property
    def is_time(self) -> bool:
        return self in _TIME_TYPES


_TIME_TYPES: Final = frozenset(
    {DataType.DATE, DataType.TIME, DataType.DATETIME, DataType.DATETIME_TZ}
)


class TimeGrain(StrEnum):
    """Time grains a semantic query can truncate to. Weeks start on Monday."""

    DAY = "day"
    WEEK = "week"
    MONTH = "month"
    QUARTER = "quarter"
    YEAR = "year"


class Cardinality(StrEnum):
    """Relationship cardinality. Values match Apache Ossie."""

    MANY_TO_ONE = "ManyToOne"
    ONE_TO_MANY = "OneToMany"
    ONE_TO_ONE = "OneToOne"


class RowSecurity(StrEnum):
    """Row-security stance of a relation.

    ``required``: every role reading it must have a row rule (``allow_all`` counts), else deny.
    ``optional``: no rule means all rows.
    ``none_by_design``: an explicit decision that no row rule is needed (lint stays quiet).
    """

    REQUIRED = "required"
    OPTIONAL = "optional"
    NONE_BY_DESIGN = "none_by_design"


class MaskKind(StrEnum):
    """Column mask strategies, applied at the scan so every later operator sees masked values."""

    NULL = "null"  # typed NULL
    REDACT = "redact"  # constant replacement, default '***'
    HASH = (
        "hash"  # hex SHA-256 of the value: pseudonymous, joinable; NOT secret for low-entropy data
    )
    PARTIAL = "partial"  # replacement + last N characters
    BAND = "band"  # numeric bucket: floor(value / width) * width
    EXPRESSION = "expression"  # operator-supplied SQL over {column}, canonical dialect


class FilterOp(StrEnum):
    """Operators allowed in structured semantic filters."""

    EQ = "="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="
    IN = "in"
    NOT_IN = "not_in"
    BETWEEN = "between"  # inclusive on both ends
    LIKE = "like"
    NOT_LIKE = "not_like"
    IS_NULL = "is_null"
    IS_NOT_NULL = "is_not_null"


class SortDirection(StrEnum):
    ASC = "asc"
    DESC = "desc"


class QueryMode(StrEnum):
    """How a request entered the pipeline."""

    SEMANTIC = "semantic"  # structured metrics/dimensions/filters
    SQL = "sql"  # SQL text: pinned to one source (native dialect) or cross-source (canonical)


class Surface(StrEnum):
    """Entry point a call arrived through. Every surface reaches the same core."""

    MCP = "mcp"
    REST = "rest"
    CLI = "cli"
    PYTHON = "python"


class AuthMethod(StrEnum):
    """How the caller's identity was established. Recorded in every audit event."""

    STATIC_TOKEN = "static_token"  # noqa: S105 - an enum label, not a secret
    TRUSTED_HEADER = "trusted_header"
    LOCAL = "local"  # CLI --as / MCP stdio --as; only when identity.allow_local is true


# --------------------------------------------------------------------------- names

_PLAIN_PART: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_$]*")


def split_path(text: str) -> tuple[str, ...]:
    """Split a dotted namespace path into parts.

    Double-quoted parts may contain dots; ``""`` inside quotes is a literal quote.
    Empty text gives the empty tuple (the namespace root). Whitespace is not trimmed
    inside quotes. Raises ``ValueError`` on an empty part or an unterminated quote.

    >>> split_path('shop.default.main."odd.name"')
    ('shop', 'default', 'main', 'odd.name')
    """
    if text == "":
        return ()
    parts: list[str] = []
    buf: list[str] = []
    i, n = 0, len(text)
    quoted_part = False
    while i < n:
        ch = text[i]
        if ch == '"':
            if buf:
                raise ValueError(f"unexpected quote inside part at offset {i}: {text!r}")
            i += 1
            while True:
                if i >= n:
                    raise ValueError(f"unterminated quote in {text!r}")
                if text[i] == '"':
                    if i + 1 < n and text[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(text[i])
                i += 1
            quoted_part = True
            if i < n and text[i] != ".":
                raise ValueError(f"expected '.' after quoted part at offset {i}: {text!r}")
            continue
        if ch == ".":
            if not buf and not quoted_part:
                raise ValueError(f"empty part at offset {i}: {text!r}")
            parts.append("".join(buf))
            buf, quoted_part = [], False
            i += 1
            if i == n:
                raise ValueError(f"trailing '.' in {text!r}")
            continue
        buf.append(ch)
        i += 1
    if not buf and not quoted_part:
        raise ValueError(f"empty part in {text!r}")
    parts.append("".join(buf))
    return tuple(parts)


def format_part(part: str) -> str:
    """Quote a namespace part when it is not a plain identifier."""
    if _PLAIN_PART.fullmatch(part):
        return part
    return '"' + part.replace('"', '""') + '"'


@dataclass(frozen=True, slots=True, order=True)
class NamespacePath:
    """A path of zero to four parts: root, source, catalog, schema, relation."""

    parts: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if len(self.parts) > 4:
            raise ValueError(f"a namespace path has at most 4 parts, got {len(self.parts)}")
        if any(p == "" for p in self.parts):
            raise ValueError("namespace path parts must be non-empty")

    @classmethod
    def parse(cls, text: str) -> NamespacePath:
        return cls(split_path(text))

    @property
    def depth(self) -> int:
        return len(self.parts)

    @property
    def node_type(self) -> NodeType | None:
        """Type of the node this path names; ``None`` for the root."""
        return (None, NodeType.SOURCE, NodeType.CATALOG, NodeType.SCHEMA, NodeType.RELATION)[
            self.depth
        ]

    def child(self, name: str) -> NamespacePath:
        return NamespacePath((*self.parts, name))

    def parent(self) -> NamespacePath:
        if not self.parts:
            raise ValueError("the root has no parent")
        return NamespacePath(self.parts[:-1])

    def is_prefix_of(self, other: NamespacePath) -> bool:
        """True when ``other`` is this node or one of its descendants."""
        return other.parts[: self.depth] == self.parts

    def to_address(self) -> Address:
        if self.depth != 4:
            raise ValueError(f"not a relation address: {self}")
        return Address(*self.parts)

    def __str__(self) -> str:
        return ".".join(format_part(p) for p in self.parts)


@dataclass(frozen=True, slots=True, order=True)
class Address:
    """Four-part address of a relation: ``source.catalog.schema.relation``."""

    source: str
    catalog: str
    schema: str
    relation: str

    @classmethod
    def parse(cls, text: str) -> Address:
        parts = split_path(text)
        if len(parts) != 4:
            raise ValueError(f"an address has exactly 4 parts, got {len(parts)}: {text!r}")
        return cls(*parts)

    @property
    def path(self) -> NamespacePath:
        return NamespacePath((self.source, self.catalog, self.schema, self.relation))

    @property
    def is_semantic(self) -> bool:
        return self.source == SEMANTIC_SOURCE

    def column(self, name: str) -> ColumnRef:
        return ColumnRef(self, name)

    def __iter__(self) -> Iterator[str]:
        return iter((self.source, self.catalog, self.schema, self.relation))

    def __str__(self) -> str:
        return str(self.path)


@dataclass(frozen=True, slots=True, order=True)
class ColumnRef:
    """Five-part reference to a column (or a semantic field)."""

    relation: Address
    column: str

    @classmethod
    def parse(cls, text: str) -> ColumnRef:
        parts = split_path(text)
        if len(parts) != 5:
            raise ValueError(f"a column reference has exactly 5 parts, got {len(parts)}: {text!r}")
        return cls(Address(*parts[:4]), parts[4])

    def __str__(self) -> str:
        return f"{self.relation}.{format_part(self.column)}"


# --------------------------------------------------------------------------- catalog objects


@dataclass(frozen=True, slots=True)
class ColumnInfo:
    """A column of a physical relation, or a field of a semantic dataset."""

    name: str
    data_type: DataType
    native_type: str = ""
    nullable: bool = True
    description: str | None = None
    tags: frozenset[str] = frozenset()

    @property
    def is_time(self) -> bool:
        return self.data_type.is_time


@dataclass(frozen=True, slots=True)
class Relation:
    """A leaf of the namespace: table, view, semantic dataset (``model``) or metric.

    ``backend_name`` holds the identifier parts used in backend SQL for physical
    relations, e.g. ``("main", "orders")`` for SQLite. It is empty for semantic objects.
    Only governed scans built by the policy engine ever render ``backend_name``.
    """

    address: Address
    kind: RelationKind
    columns: tuple[ColumnInfo, ...] = ()
    description: str | None = None
    source_type: SourceType | None = None
    backend_name: tuple[str, ...] = ()
    row_security: RowSecurity = RowSecurity.OPTIONAL
    owner: str | None = None
    tags: frozenset[str] = frozenset()
    extra: dict[str, JsonValue] = field(default_factory=dict, compare=False, hash=False)

    @property
    def is_physical(self) -> bool:
        return self.kind in (RelationKind.TABLE, RelationKind.VIEW)

    def column(self, name: str) -> ColumnInfo | None:
        """Exact-name column lookup. Dialect-aware matching is the binder's job."""
        for col in self.columns:
            if col.name == name:
                return col
        return None


@dataclass(frozen=True, slots=True)
class SourceInfo:
    """A configured source as the catalog sees it."""

    name: str
    source_type: SourceType | None  # None for the semantic pseudo-source
    dialect: str
    description: str | None = None
    status: SourceStatus = SourceStatus.OK
    federation: bool = True
    native_catalogs: tuple[str, ...] = ()  # backend catalog names that map to this source
    default_schema: str | None = None
    truncated: bool = False  # introspection hit expose.max_relations: the listing is partial
