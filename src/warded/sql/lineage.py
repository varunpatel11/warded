"""Column lineage and output types for explain and masked-column flags. Owner: WP-2."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Literal

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.expressions.datatypes import DType
from sqlglot.lineage import Node, lineage
from sqlglot.optimizer.annotate_types import annotate_types
from sqlglot.optimizer.scope import build_scope

from warded.ir import SCAN_TABLE_PREFIX
from warded.sql.qualify import GovernedSchema, columns_by_scan, mapping_schema
from warded.types import DataType

__all__ = ["ColumnLineage", "column_lineage", "logical_type"]

Transform = Literal["direct", "expression", "aggregate", "window"]


@dataclass(frozen=True, slots=True)
class ColumnLineage:
    output: str
    data_type: DataType
    inputs: tuple[tuple[str, str], ...]  # (scan_id, column) leaves
    transform: Literal["direct", "expression", "aggregate", "window"]


_T = DType
_TYPE_MAP: Final[dict[DataType, frozenset[DType]]] = {
    DataType.STRING: frozenset(exp.DataType.TEXT_TYPES) | {_T.CHAR, _T.NCHAR, _T.UUID},
    DataType.INTEGER: frozenset(exp.DataType.INTEGER_TYPES),
    DataType.DECIMAL: frozenset({_T.DECIMAL, _T.BIGDECIMAL, _T.MONEY, _T.SMALLMONEY}),
    DataType.FLOAT: frozenset({_T.FLOAT, _T.DOUBLE}),
    DataType.BOOLEAN: frozenset({_T.BOOLEAN}),
    DataType.DATE: frozenset({_T.DATE, _T.DATE32}),
    DataType.TIME: frozenset({_T.TIME, _T.TIMETZ}),
    DataType.DATETIME: frozenset({_T.DATETIME, _T.TIMESTAMP, _T.TIMESTAMP_S, _T.TIMESTAMP_MS,
                                  _T.TIMESTAMP_NS, _T.DATETIME64}),
    DataType.DATETIME_TZ: frozenset({_T.TIMESTAMPTZ, _T.TIMESTAMPLTZ}),
}  # fmt: skip
_RANK: Final[dict[str, int]] = {"direct": 0, "expression": 1, "aggregate": 2, "window": 3}


def logical_type(data_type: exp.DataType | None) -> DataType:
    """Map a SQLGlot type to a logical type; anything unknown is OPAQUE."""
    if data_type is None:
        return DataType.OPAQUE
    for logical, types in _TYPE_MAP.items():
        if data_type.this in types:
            return logical
    return DataType.OPAQUE


def _classify(expression: exp.Expr) -> Transform:
    target = expression.unalias() if isinstance(expression, exp.Alias) else expression
    if isinstance(target, (exp.Table, exp.Query)):
        return "direct"
    if target.find(exp.Window) is not None:
        return "window"
    if target.find(exp.AggFunc) is not None:
        return "aggregate"
    if isinstance(target, exp.Column):
        return "direct"
    return "expression"


def _leaf_column(node: Node, dialect: str) -> str:
    try:
        parsed = sqlglot.parse_one(node.name, read=dialect)
    except SqlglotError:
        return node.name.rsplit(".", 1)[-1].strip('"`')
    return parsed.name if isinstance(parsed, exp.Column) else node.name


def _trace(root: Node, dialect: str) -> tuple[tuple[tuple[str, str], ...], Transform]:
    inputs: list[tuple[str, str]] = []
    transform: Transform = "direct"
    for node in root.walk():
        expression = node.expression
        if isinstance(expression, exp.Table):
            name = expression.name
            if name.startswith(SCAN_TABLE_PREFIX):
                leaf = (name[len(SCAN_TABLE_PREFIX) :], _leaf_column(node, dialect))
                if leaf not in inputs:
                    inputs.append(leaf)
            continue
        kind = _classify(expression)
        if _RANK[kind] > _RANK[transform]:
            transform = kind
    return tuple(inputs), transform


def column_lineage(
    qualified: exp.Expr, *, schema: GovernedSchema, dialect: str
) -> list[ColumnLineage]:
    """One entry per output column, in output order, using ``sqlglot.lineage`` with the
    governed schema (always pass the schema: without it SQLGlot invents placeholder
    leaves). Types come from ``sqlglot.optimizer.annotate_types``; unknown -> OPAQUE."""
    if not isinstance(qualified, exp.Query):
        return []
    sg_schema = mapping_schema(schema, dialect)
    tree = qualified.copy()
    typed = annotate_types(qualified.copy(), schema=sg_schema, dialect=dialect)
    types = [logical_type(s.type) for s in typed.selects] if isinstance(typed, exp.Query) else []
    scope = build_scope(tree)
    out: list[ColumnLineage] = []
    for index, name in enumerate(tree.named_selects):
        data_type = types[index] if index < len(types) else DataType.OPAQUE
        try:
            root = lineage(name, tree, schema=sg_schema, dialect=dialect, scope=scope)
        except (SqlglotError, ValueError, KeyError):
            # Untraceable output: report every column the query reads, so a masked-column
            # flag derived from these inputs errs on the side of "masked".
            read = columns_by_scan(tree)
            fallback = tuple((scan, col) for scan in sorted(read) for col in sorted(read[scan]))
            out.append(ColumnLineage(name, data_type, fallback, "expression"))
            continue
        inputs, transform = _trace(root, dialect)
        rows = _whole_rows(tree, index, schema)
        if rows:  # a whole-row reference (SELECT c FROM t AS c) carries every column
            inputs = tuple(dict.fromkeys([*inputs, *rows]))
            transform = "expression" if transform == "direct" else transform
        out.append(ColumnLineage(name, data_type, inputs, transform))
    return out


def _whole_rows(tree: exp.Query, index: int, schema: GovernedSchema) -> list[tuple[str, str]]:
    """Leaves of the whole-row references in output ``index``: every governed column of
    the scan a reference names, or of every scan when the name is not a scan's alias
    (a CTE or derived table), so a masked-column flag errs on the side of "masked"."""
    selects = tree.selects
    if index >= len(selects):
        return []
    wholes = list(selects[index].find_all(exp.TableColumn))
    if not wholes:
        return []
    scans = {t.alias_or_name: t.name for t in tree.find_all(exp.Table) if t.name in schema}
    leaves: list[tuple[str, str]] = []
    for whole in wholes:
        names = [scans[whole.name]] if whole.name in scans else sorted(set(scans.values()))
        for table in names:
            leaves.extend((table[len(SCAN_TABLE_PREFIX) :], column) for column, _ in schema[table])
    return leaves
