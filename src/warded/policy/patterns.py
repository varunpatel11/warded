"""Pattern matching and SQL-building helpers shared by the policy modules. Owner: WP-4.

Relation patterns have four parts and column patterns five; a part ``*`` matches any one
part, and a bare ``*`` matches everything. Data-policy patterns (masks, row filters,
column tags, relation security) match case-insensitively: a wider match there only adds
masking, filtering or tags, so it fails closed. Grant paths never use these helpers:
admission matches exact namespace parts (see ``warded.policy.grants``).
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from fnmatch import fnmatchcase
from typing import Final

from sqlglot import exp
from sqlglot.tokens import Tokenizer

from warded.config.loader import LoadedConfig
from warded.errors import ErrorCode, WardedError
from warded.types import Address, ColumnInfo, DataType, Relation, RowSecurity, split_path

__all__ = [
    "SCAN_ALIAS",
    "backend_table",
    "column_matches",
    "display_sql",
    "effective_tags",
    "ident",
    "is_false",
    "parse_pattern",
    "relation_matches",
    "row_security",
    "scan_column",
    "sql_type",
]

SCAN_ALIAS: Final = "__warded_t"
"""Alias of the backend table inside every governed select and ``via`` sub-select.

Row predicates qualify their columns with it. Nested ``via`` sub-selects reuse the same
alias on purpose: SQL scoping binds each reference to the innermost select, which is the
relation the predicate was written for."""

_SAFE_IDENTIFIER: Final = re.compile(r"[a-z_][a-z0-9_]*")

_SQL_TYPES: Final = {
    DataType.STRING: "TEXT",
    DataType.INTEGER: "BIGINT",
    DataType.DECIMAL: "DECIMAL(38, 10)",
    DataType.FLOAT: "DOUBLE",
    DataType.BOOLEAN: "BOOLEAN",
    DataType.DATE: "DATE",
    DataType.TIME: "TIME",
    DataType.DATETIME: "TIMESTAMP",
    DataType.DATETIME_TZ: "TIMESTAMPTZ",
}


def ident(name: str) -> exp.Identifier:
    """Identifier for a backend name: unquoted only when it is a lowercase plain name and
    not a keyword, so case-sensitive backends see the exact introspected name."""
    plain = _SAFE_IDENTIFIER.fullmatch(name) is not None and name.upper() not in Tokenizer.KEYWORDS
    return exp.Identifier(this=name, quoted=not plain)


def scan_column(name: str) -> exp.Column:
    """``__warded_t.<name>``: a raw column of the scanned backend table."""
    return exp.Column(this=ident(name), table=exp.Identifier(this=SCAN_ALIAS, quoted=False))


def backend_table(relation: Relation) -> exp.Table:
    """``<backend name> AS __warded_t``. Only governed scans ever render backend names."""
    parts = relation.backend_name
    if not 1 <= len(parts) <= 3 or not relation.is_physical:
        raise WardedError(
            ErrorCode.INTERNAL_ERROR, f"relation {relation.address} has no usable backend name"
        )
    args: dict[str, exp.Expr] = {"this": ident(parts[-1])}
    if len(parts) >= 2:
        args["db"] = ident(parts[-2])
    if len(parts) == 3:
        args["catalog"] = ident(parts[0])
    table = exp.Table(**args)
    table.set("alias", exp.TableAlias(this=exp.Identifier(this=SCAN_ALIAS, quoted=False)))
    return table


def sql_type(data_type: DataType) -> exp.DataType | None:
    """Canonical SQL type for a logical type; None for OPAQUE."""
    text = _SQL_TYPES.get(data_type)
    return exp.DataType.build(text) if text is not None else None


def is_false(predicate: exp.Expr | None) -> bool:
    """True when a compiled row predicate is the literal FALSE (matches no row)."""
    return isinstance(predicate, exp.Boolean) and predicate.this is False


def display_sql(predicate: exp.Expr) -> str:
    """Readable canonical SQL for explain and audit: the scan alias is dropped."""
    tree = predicate.copy()
    for column in list(tree.find_all(exp.Column)):
        if column.table == SCAN_ALIAS:
            column.set("table", None)
    for table in list(tree.find_all(exp.Table)):
        if table.alias == SCAN_ALIAS:
            table.set("alias", None)
    return tree.sql(dialect="duckdb")


# --------------------------------------------------------------------------- patterns


def parse_pattern(text: str) -> tuple[str, ...] | None:
    """Parts of a pattern, ``()`` for a bare ``*``, or None when it cannot be parsed."""
    if text.strip() == "*":
        return ()
    try:
        return split_path(text)
    except ValueError:
        return None


def _match(pattern: tuple[str, ...], parts: tuple[str, ...]) -> bool:
    if pattern == ():
        return True
    if len(pattern) != len(parts):
        return False
    return all(
        p == "*" or fnmatchcase(v.lower(), p.lower()) for p, v in zip(pattern, parts, strict=True)
    )


def relation_matches(pattern: str, address: Address) -> bool:
    """Four-part relation pattern or ``*``."""
    parts = parse_pattern(pattern)
    return parts is not None and (parts == () or len(parts) == 4) and _match(parts, tuple(address))


def column_matches(pattern: str, address: Address, column: str) -> bool:
    """Five-part column pattern or ``*``."""
    parts = parse_pattern(pattern)
    return (
        parts is not None and (parts == () or len(parts) == 5) and _match(parts, (*address, column))
    )


def effective_tags(config: LoadedConfig, address: Address, column: ColumnInfo) -> frozenset[str]:
    """Tags from the catalog plus every ``column_tags`` pattern of policies.yaml that matches.

    The catalog is expected to apply ``column_tags`` already; applying them here as well
    means a catalog that forgot to (or a fake one) can only lose tags, never governance."""
    tags = set(column.tags)
    for pattern, extra in config.policies.column_tags.items():
        if column_matches(pattern, address, column.name):
            tags.update(extra)
    return frozenset(tags)


_STRICTNESS: Final = {
    RowSecurity.NONE_BY_DESIGN: 0,
    RowSecurity.OPTIONAL: 1,
    RowSecurity.REQUIRED: 2,
}


def _strictest(stances: Iterable[RowSecurity]) -> RowSecurity:
    return max(stances, key=_STRICTNESS.__getitem__)


def row_security(config: LoadedConfig, relation: Relation) -> RowSecurity:
    """Effective row-security stance. Precedence: matching ``relation_security`` patterns
    (strictest wins), then the source's explicit ``row_security``, then
    ``defaults.row_security``. The catalog's own stance can only make it stricter
    (``required`` from the catalog always holds)."""
    address = relation.address
    matched = [
        stance
        for pattern, stance in config.policies.relation_security.items()
        if relation_matches(pattern, address)
    ]
    if matched:
        stance = _strictest(matched)
    else:
        stance = config.policies.defaults.row_security
        for source in config.sources.sources:
            if source.name == address.source and "row_security" in source.model_fields_set:
                stance = source.row_security
    if relation.row_security is RowSecurity.REQUIRED:
        return RowSecurity.REQUIRED
    return stance
