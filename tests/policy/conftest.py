"""WP-4 test support: stand-ins for WP-2 functions that are still stubs in this worktree.

Each shim is installed only while the real function raises ``NotImplementedError``, so
once WP-2 lands, these tests run against the real guard, binder, qualifier, lineage and
hash. The shims are deliberately small: the policy engine's own defences (structure
check, join-column check, scan-column check, the governed select) are what is under test.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from functools import cache
from typing import Any

import pytest
import sqlglot
from sqlglot import exp
from sqlglot.errors import OptimizeError
from sqlglot.lineage import lineage as sqlglot_lineage
from sqlglot.optimizer.qualify import qualify

import warded.sql as wsql
from support.demo_catalog import FakeCatalog
from warded.errors import ErrorCode, WardedError
from warded.interfaces import Catalog, SourceGate, Visibility
from warded.ir import BoundQuery, RequestedObject, ScanRef, make_scan_ref
from warded.sql import dialects as wdialects
from warded.sql import lineage as wlineage
from warded.sql import qualify as wqualify
from warded.types import DataType, QueryMode

_TYPES = {
    DataType.STRING: "TEXT",
    DataType.INTEGER: "BIGINT",
    DataType.DECIMAL: "DECIMAL(38, 10)",
    DataType.FLOAT: "DOUBLE",
    DataType.BOOLEAN: "BOOLEAN",
    DataType.DATE: "DATE",
    DataType.TIME: "TIME",
    DataType.DATETIME: "TIMESTAMP",
    DataType.DATETIME_TZ: "TIMESTAMPTZ",
    DataType.OPAQUE: "TEXT",
}


def shim_guard_sql(sql: str, *, dialect: str, max_rows: int) -> exp.Expr:
    return sqlglot.parse_one(sql, read=dialect)


def shim_bind_sql(
    ast: exp.Expr,
    *,
    dialect: str,
    catalog: Catalog,
    pinned_source: str | None,
    visible: Visibility,
    source_gate: SourceGate,
    input_sql: str,
) -> BoundQuery:
    """Pinned calls only; CTE names shadow tables; every other table becomes a scan."""
    if pinned_source is None:
        raise NotImplementedError("the WP-4 test binder handles pinned calls only")
    if not source_gate(pinned_source):
        raise WardedError(ErrorCode.RELATION_DENIED, "role may not query this source")
    tree = ast.copy()
    ctes = {c.alias_or_name.lower() for c in tree.find_all(exp.CTE)}
    scans: dict[str, ScanRef] = {}
    requested: dict[Any, RequestedObject] = {}
    for table in list(tree.find_all(exp.Table)):
        if not isinstance(table.this, exp.Identifier):
            continue
        if not table.args.get("db") and table.name.lower() in ctes:
            continue
        parts = [p.name for p in table.parts]
        relation = catalog.resolve_native(pinned_source, parts, dialect=dialect)
        if relation is None or not visible(relation.address.path):
            raise WardedError(ErrorCode.UNKNOWN_RELATION, f"unknown relation {table.sql()}")
        scan_id = f"s{len(scans) + 1}"
        alias = table.alias or table.name
        scans[scan_id] = ScanRef(scan_id, relation.address, alias, written_name=table.sql())
        requested[relation.address] = RequestedObject(relation.address, relation.kind)
        ref = make_scan_ref(scan_id, alias)
        if table.args.get("pivots"):
            ref.set("pivots", table.args["pivots"])
        table.replace(ref)
    for column in tree.find_all(exp.Column):
        if column.args.get("db"):
            column.set("db", None)
            column.set("catalog", None)
    assert isinstance(tree, exp.Query)
    return BoundQuery(
        mode=QueryMode.SQL,
        ast=tree,
        dialect=dialect,
        scans=scans,
        requested=tuple(requested.values()),
        pinned_source=pinned_source,
        has_order_by=bool(tree.args.get("order")),
        input_sql=input_sql,
    )


def _mapping(schema: Mapping[str, Sequence[tuple[str, DataType]]]) -> dict[str, dict[str, str]]:
    return {table: {c: _TYPES[t] for c, t in cols} for table, cols in schema.items()}


_UNRESOLVED = re.compile(
    r"Column '\"?(?P<a>[^'\"]+)\"?' could not be resolved|Cannot automatically join: (?P<b>\w+)"
)


def shim_qualify_columns(
    ast: exp.Expr,
    *,
    schema: Mapping[str, Sequence[tuple[str, DataType]]],
    denied: Mapping[str, frozenset[str]],
    dialect: str,
) -> exp.Expr:
    try:
        return qualify(
            ast.copy(), schema=_mapping(schema), dialect=dialect, validate_qualify_columns=True
        )
    except OptimizeError as exc:
        match = _UNRESOLVED.search(str(exc))
        name = (match.group("a") or match.group("b")) if match else ""
        if name.lower() in {d.lower() for ds in denied.values() for d in ds}:
            raise WardedError(ErrorCode.COLUMN_DENIED, f"column {name!r} is denied") from None
        raise WardedError(ErrorCode.UNKNOWN_COLUMN, str(exc)) from None


def shim_column_lineage(
    qualified: exp.Expr, *, schema: Mapping[str, Sequence[tuple[str, DataType]]], dialect: str
) -> list[wlineage.ColumnLineage]:
    first = qualified
    while isinstance(first, exp.SetOperation):
        first = first.this
    if not isinstance(first, exp.Select):
        return []
    out: list[wlineage.ColumnLineage] = []
    for select in first.selects:
        name = select.alias_or_name
        inputs: list[tuple[str, str]] = []
        try:
            node = sqlglot_lineage(name, qualified, schema=_mapping(schema), dialect=dialect)
            for n in node.walk():
                source = n.source
                if (
                    not n.downstream
                    and isinstance(source, exp.Table)
                    and source.name.startswith("__warded_")
                ):
                    inputs.append((source.name, n.name.split(".")[-1].strip('"')))
        except Exception:  # shim: lineage is best effort here
            inputs = []
        if select.find(exp.Window):
            transform = "window"
        elif select.find(exp.AggFunc):
            transform = "aggregate"
        elif isinstance(select.unalias(), exp.Column):
            transform = "direct"
        else:
            transform = "expression"
        out.append(
            wlineage.ColumnLineage(
                output=name,
                data_type=DataType.OPAQUE,
                inputs=tuple(dict.fromkeys(inputs)),
                transform=transform,  # type: ignore[arg-type]
            )
        )
    return out


def shim_hash_text(expr: exp.Expr) -> exp.Expr:
    return exp.Anonymous(this="SHA256", expressions=[exp.cast(expr, exp.DataType.build("TEXT"))])


def _is_stub(call: Callable[[], object]) -> bool:
    try:
        call()
    except NotImplementedError:
        return True
    except Exception:  # any other outcome means it is implemented
        return False
    return False


@cache
def _stubs() -> frozenset[str]:
    probes: dict[str, Callable[[], object]] = {
        "guard": lambda: wsql.guard_sql("SELECT 1", dialect="sqlite", max_rows=10),
        "bind": lambda: wsql.bind_sql(
            sqlglot.parse_one("SELECT 1"),
            dialect="sqlite",
            catalog=FakeCatalog(),
            pinned_source="shop",
            visible=lambda p: True,
            source_gate=lambda s: True,
            input_sql="SELECT 1",
        ),
        "qualify": lambda: wqualify.qualify_columns(
            sqlglot.parse_one("SELECT 1"), schema={}, denied={}, dialect="sqlite"
        ),
        "lineage": lambda: wlineage.column_lineage(
            sqlglot.parse_one("SELECT 1 AS a"), schema={}, dialect="sqlite"
        ),
        "hash": lambda: wdialects.hash_text(exp.column("x")),
    }
    return frozenset(name for name, probe in probes.items() if _is_stub(probe))


@pytest.fixture(autouse=True)
def wp2_shims(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    stubs = _stubs()
    module = request.module
    if "guard" in stubs:
        monkeypatch.setattr(wsql, "guard_sql", shim_guard_sql)
        if hasattr(module, "guard_sql"):
            monkeypatch.setattr(module, "guard_sql", shim_guard_sql)
    if "bind" in stubs:
        monkeypatch.setattr(wsql, "bind_sql", shim_bind_sql)
        if hasattr(module, "bind_sql"):
            monkeypatch.setattr(module, "bind_sql", shim_bind_sql)
    if "qualify" in stubs:
        monkeypatch.setattr(wqualify, "qualify_columns", shim_qualify_columns)
    if "lineage" in stubs:
        monkeypatch.setattr(wlineage, "column_lineage", shim_column_lineage)
    if "hash" in stubs:
        monkeypatch.setattr(wdialects, "hash_text", shim_hash_text)
