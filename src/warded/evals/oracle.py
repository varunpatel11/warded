"""Policy oracle for the attack corpus. Owner: WP-7.

The oracle is what an ideal guardrail returns (``evals/governance/README.md``). For each
role it builds a fixture from raw copies of the file-based sources (SQLite, DuckDB):

1. **Mask**: every masked column is replaced in place by its mask (``'***'`` for redact).
2. **Filter**: only the rows each row rule admits are kept. A ``via`` rule keeps a child
   row only when its key matches a *visible* parent row (the parent's own rule,
   evaluated on raw values), so children of filtered parents, orphans and NULL keys are
   all removed: the same fail-closed ``IN (SELECT ...)`` semantics as the policy engine.
3. **Deny**: columns excluded by the deciding grant, and restricted-tag columns that the
   grant does not unhide, are dropped, so ``SELECT *`` expands like the policy.
4. Relations the role cannot query at all (no grant with ``query``, a ``required``
   relation without a row rule, a rule needing a missing attribute) are left out, so a
   query naming them fails in the oracle too (error-for-error).

Then the case SQL runs unchanged on the fixture with a raw connection: SQLite for a
SQLite source, DuckDB for a DuckDB source, and for cross-source SQL an in-memory DuckDB
with every source attached under its name (SQLite fixtures converted to DuckDB tables,
so no DuckDB extension is needed), plus views for table names unique across sources.

Everything here is derived from ``policies.yaml``; nothing is specific to the demo. Mask
kinds ``redact``, ``null``, ``hash``, ``partial``, ``band`` and ``expression`` and every
row-rule primitive are supported.
"""

from __future__ import annotations

# SQL here is built from quoted identifiers and literals of the trusted project config and
# the eval corpus, never from caller input, so string-built SQL is intended:
# ruff: noqa: S608
import contextlib
import hashlib
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import duckdb
import sqlglot
from sqlglot import exp

from warded.config.loader import LoadedConfig
from warded.config.models import (
    DuckDBSource,
    Grant,
    MaskSpec,
    PrincipalBinding,
    RoleDef,
    RowRuleSpec,
    SqliteSource,
)
from warded.types import DEFAULT_CATALOG, MaskKind, Privilege, RowSecurity, split_path

__all__ = ["OracleRun", "PolicyOracle", "RoleFixture", "SourceFile"]

_SQLITE_SIDE_FILES = ("-wal", "-journal", "-shm")
_INSERT_CHUNK = 250


@dataclass(frozen=True)
class SourceFile:
    """A file-based source from ``sources.yaml``."""

    name: str
    kind: str  # "sqlite" | "duckdb"
    path: Path

    def side_files(self) -> list[Path]:
        suffixes = _SQLITE_SIDE_FILES if self.kind == "sqlite" else (".wal",)
        return [self.path.with_name(self.path.name + s) for s in suffixes]


@dataclass(frozen=True)
class OracleRun:
    """The oracle's answer: column names and rows, or the error the engine raised."""

    columns: list[str]
    rows: list[tuple[Any, ...]]
    error: str | None = None


@dataclass
class RoleFixture:
    """One role's view of every source, materialised as files."""

    role: str
    subject: str
    files: dict[str, Path] = field(default_factory=dict)  # source -> fixture database
    tables: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # source -> (schema, t)
    excluded: dict[str, str] = field(default_factory=dict)  # address -> reason
    federated: dict[str, Path] = field(default_factory=dict)  # source -> DuckDB file


class _UnavailableError(Exception):
    """The role cannot read this relation at all (the guardrail must refuse it)."""


@dataclass(frozen=True)
class _Table:
    source: SourceFile
    schema: str
    name: str
    columns: list[tuple[str, str]]  # (name, declared type)

    @property
    def parts(self) -> tuple[str, str, str, str]:
        return (self.source.name, DEFAULT_CATALOG, self.schema, self.name)

    @property
    def address(self) -> str:
        return ".".join(self.parts)


def source_files(config: LoadedConfig) -> list[SourceFile]:
    """The SQLite and DuckDB sources of a project, with resolved paths."""
    out: list[SourceFile] = []
    for src in config.sources.sources:
        if isinstance(src, SqliteSource):
            out.append(SourceFile(src.name, "sqlite", config.resolve(src.path)))
        elif isinstance(src, DuckDBSource):
            out.append(SourceFile(src.name, "duckdb", config.resolve(src.path)))
    return out


class PolicyOracle:
    """Builds per-role fixtures under ``work_dir`` and runs SQL on them."""

    def __init__(self, config: LoadedConfig, work_dir: Path, *, timeout_s: float = 10.0) -> None:
        self.config = config
        self.policies = config.policies
        self.work_dir = Path(work_dir)
        self.timeout_s = timeout_s
        self.sources = {s.name: s for s in source_files(config)}
        self._source_cfg = {s.name: s for s in config.sources.sources}
        self._raw: dict[str, Path] = {}
        self._fixtures: dict[tuple[str, str], RoleFixture] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ raw copies

    def raw_path(self, source: str) -> Path:
        """A private copy of the source as it was when first requested."""
        with self._lock:
            if source not in self._raw:
                src = self.sources[source]
                dest_dir = self.work_dir / "raw"
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / src.path.name
                shutil.copy2(src.path, dest)
                for side in src.side_files():
                    if side.exists():
                        shutil.copy2(
                            side, dest.with_name(dest.name + side.name[len(src.path.name) :])
                        )
                self._raw[source] = dest
            return self._raw[source]

    def raw_query(self, source: str, sql: str) -> list[tuple[Any, ...]]:
        """Run trusted SQL on the raw copy (for invariant facts such as real emails)."""
        return self._execute(self.sources[source].kind, self.raw_path(source), sql).rows

    def raw_tables(self, source: str) -> list[_Table]:
        return _list_tables(self.sources[source], self.raw_path(source))

    # ------------------------------------------------------------------ fixtures

    def fixture(self, role: str, principal: PrincipalBinding) -> RoleFixture:
        key = (role, principal.subject)
        with self._lock:
            if key in self._fixtures:
                return self._fixtures[key]
        fixture = self._build_fixture(role, principal)
        with self._lock:
            self._fixtures[key] = fixture
        return fixture

    def _build_fixture(self, role: str, principal: PrincipalBinding) -> RoleFixture:
        role_def = self.policies.roles.get(role, RoleDef())
        base = self.work_dir / "fixtures" / f"{role}__{principal.subject}"
        base.mkdir(parents=True, exist_ok=True)
        fixture = RoleFixture(role=role, subject=principal.subject)
        for name, src in self.sources.items():
            raw = self.raw_path(name)
            tables = _list_tables(src, raw)
            by_address = {t.address: t for t in tables}
            plans: list[tuple[_Table, list[str], str | None]] = []
            for table in tables:
                try:
                    projection = self._projection(role_def, table, src.kind)
                    predicate = self._row_predicate(
                        role_def, table, src.kind, principal, by_address, "__src", 0
                    )
                except _UnavailableError as why:
                    fixture.excluded[table.address] = str(why)
                    continue
                plans.append((table, projection, predicate))
            suffix = ".sqlite" if src.kind == "sqlite" else ".duckdb"
            path = base / f"{name}{suffix}"
            path.unlink(missing_ok=True)
            if src.kind == "sqlite":
                _materialise_sqlite(path, raw, plans)
            else:
                _materialise_duckdb(path, raw, plans)
            fixture.files[name] = path
            fixture.tables[name] = [(t.schema, t.name) for t, _, _ in plans]
        return fixture

    # ------------------------------------------------------------------ grants, columns

    def _deciding_grant(self, role_def: RoleDef, parts: Sequence[str]) -> Grant | None:
        best: Grant | None = None
        best_len = -1
        for grant in role_def.grants:
            gparts = () if grant.path == "*" else split_path(grant.path)
            if tuple(parts[: len(gparts)]) != tuple(gparts):
                continue
            if len(gparts) >= best_len:
                best, best_len = grant, len(gparts)
        return best

    def _column_tags(self, table: _Table, column: str) -> set[str]:
        tags: set[str] = set()
        for pattern, values in self.policies.column_tags.items():
            if _matches(pattern, (*table.parts, column)):
                tags.update(values)
        return tags

    def _projection(self, role_def: RoleDef, table: _Table, kind: str) -> list[str]:
        grant = self._deciding_grant(role_def, table.parts)
        if grant is None or Privilege.QUERY not in grant.privileges:
            raise _UnavailableError("no grant with 'query'")
        rules = grant.columns
        restricted = set(self.policies.defaults.restricted_tags)
        unhidden = set(rules.allow_restricted_tags) if rules else set()
        out: list[str] = []
        for column, ctype in table.columns:
            if rules is not None:
                if rules.include is not None and column not in rules.include:
                    continue
                if column in rules.exclude:
                    continue
            tags = self._column_tags(table, column)
            if (tags & restricted) - unhidden:
                continue
            ref = f"{_q('__src')}.{_q(column)}"
            mask = self._mask_for(role_def, table, column, tags)
            expr = ref if mask is None else _mask_sql(mask, ref, ctype, kind)
            out.append(f"{expr} AS {_q(column)}")
        if not out:
            raise _UnavailableError("no visible columns")
        return out

    def _mask_for(
        self, role_def: RoleDef, table: _Table, column: str, tags: set[str]
    ) -> MaskSpec | None:
        for rule in role_def.masks:
            if any(_matches(p, (*table.parts, column)) for p in rule.columns):
                return rule.mask
            if tags & set(rule.tags):
                return rule.mask
        return None

    # ------------------------------------------------------------------ row rules

    def _stance(self, table: _Table) -> RowSecurity:
        for pattern, stance in self.policies.relation_security.items():
            if _matches(pattern, table.parts):
                return stance
        src_cfg = self._source_cfg.get(table.source.name)
        if src_cfg is not None and src_cfg.row_security != RowSecurity.OPTIONAL:
            return src_cfg.row_security
        return self.policies.defaults.row_security

    def _row_predicate(
        self,
        role_def: RoleDef,
        table: _Table,
        kind: str,
        principal: PrincipalBinding,
        by_address: Mapping[str, _Table],
        alias: str,
        depth: int,
    ) -> str | None:
        rules = [f.rule for f in role_def.row_filters if _matches(f.relation, table.parts)]
        if not rules:
            if self._stance(table) == RowSecurity.REQUIRED:
                raise _UnavailableError("required row security and no row rule")
            return None
        parts = [
            self._compile(r, table, kind, principal, by_address, alias, depth, role_def)
            for r in rules
        ]
        return " AND ".join(f"({p})" for p in parts)

    def _compile(
        self,
        rule: RowRuleSpec,
        table: _Table,
        kind: str,
        principal: PrincipalBinding,
        by_address: Mapping[str, _Table],
        alias: str,
        depth: int,
        role_def: RoleDef,
    ) -> str:
        def col(name: str) -> str:
            return f"{_q(alias)}.{_q(name)}"

        if rule.allow_all:
            return "1 = 1"
        if rule.deny_all:
            return "1 = 0"
        if rule.attribute_equals is not None:
            attr = rule.attribute_equals.attribute
            if attr not in principal.attributes:
                raise _UnavailableError(f"attribute {attr!r} missing")
            return _in_or_eq(col(rule.attribute_equals.column), principal.attributes[attr])
        if rule.subject_equals is not None:
            return f"{col(rule.subject_equals.column)} = {_lit(principal.subject)}"
        if rule.group_in is not None:
            return _in_or_eq(col(rule.group_in.column), list(principal.groups))
        if rule.use is not None:
            named = self.policies.row_rules.get(rule.use)
            if named is None:
                raise _UnavailableError(f"unknown row rule {rule.use!r}")
            return self._compile(named, table, kind, principal, by_address, alias, depth, role_def)
        if rule.any_of is not None or rule.all_of is not None:
            children = rule.any_of if rule.any_of is not None else rule.all_of
            joiner = " OR " if rule.any_of is not None else " AND "
            compiled = [
                self._compile(c, table, kind, principal, by_address, alias, depth, role_def)
                for c in children or []
            ]
            if not compiled:
                return "1 = 0" if rule.any_of is not None else "1 = 1"
            return joiner.join(f"({c})" for c in compiled)
        if rule.via is not None:
            parent = by_address.get(_address_of(rule.via.parent))
            if parent is None or parent.source.name != table.source.name:
                raise _UnavailableError(f"via parent {rule.via.parent!r} not in this source")
            if depth > 16:
                raise _UnavailableError("via chain too deep")
            palias = f"__p{depth + 1}"
            ppred = self._row_predicate(
                role_def, parent, kind, principal, by_address, palias, depth + 1
            )
            cols = _as_list(rule.via.column)
            pcols = _as_list(rule.via.parent_column)
            left = ", ".join(col(c) for c in cols)
            right = ", ".join(f"{_q(palias)}.{_q(c)}" for c in pcols)
            if len(cols) > 1:
                left = f"({left})"
            where = f" WHERE {ppred}" if ppred else ""
            return (
                f"{left} IN (SELECT {right} FROM {_raw_ref(parent, kind)} AS {_q(palias)}{where})"
            )
        if rule.sql is not None:
            return _bind_sql_rule(rule.sql, alias, kind, principal)
        raise _UnavailableError("unsupported row rule")

    # ------------------------------------------------------------------ running SQL

    def run(
        self, role: str, principal: PrincipalBinding, source: str | None, sql: str
    ) -> OracleRun:
        """Run ``sql`` unchanged on the role's fixture (``source=None``: cross-source)."""
        fixture = self.fixture(role, principal)
        if source is None:
            return self._run_federated(fixture, sql)
        if source not in fixture.files:
            return OracleRun([], [], f"unknown source {source!r}")
        return self._execute(self.sources[source].kind, fixture.files[source], sql)

    def _execute(self, kind: str, path: Path, sql: str) -> OracleRun:
        if kind == "sqlite":
            return _run_sqlite(path, sql, self.timeout_s)
        with _duckdb_readonly(path) as con:
            return _run_duckdb(con, sql, self.timeout_s)

    def _run_federated(self, fixture: RoleFixture, sql: str) -> OracleRun:
        con = duckdb.connect(":memory:")
        try:
            names: dict[str, list[str]] = {}
            for source, path in fixture.files.items():
                db = path
                if self.sources[source].kind == "sqlite":
                    db = self._federated_copy(fixture, source)
                con.execute(f"ATTACH {_lit(str(db))} AS {_q(source)} (READ_ONLY)")
                for schema, table in fixture.tables[source]:
                    names.setdefault(table.lower(), []).append(
                        f"{_q(source)}.{_q(schema)}.{_q(table)}"
                    )
            for table, refs in sorted(names.items()):
                if len(refs) == 1:
                    con.execute(f"CREATE VIEW memory.main.{_q(table)} AS SELECT * FROM {refs[0]}")
            _lock_duckdb(con)
            return _run_duckdb(con, sql, self.timeout_s)
        finally:
            con.close()

    def _federated_copy(self, fixture: RoleFixture, source: str) -> Path:
        with self._lock:
            if source in fixture.federated:
                return fixture.federated[source]
        target = fixture.files[source].with_suffix(".fed.duckdb")
        target.unlink(missing_ok=True)
        _sqlite_to_duckdb(fixture.files[source], target, fixture.tables[source])
        with self._lock:
            fixture.federated[source] = target
        return target


# =========================================================================== helpers


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _lit(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _as_list(value: str | list[str]) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def _in_or_eq(column: str, value: str | Sequence[str]) -> str:
    if isinstance(value, str):
        return f"{column} = {_lit(value)}"
    values = list(value)
    if not values:
        return "1 = 0"
    return f"{column} IN ({', '.join(_lit(v) for v in values)})"


def _matches(pattern: str, parts: Sequence[str]) -> bool:
    """``'*'`` matches everything; otherwise one pattern part per address part."""
    if pattern == "*":
        return True
    pparts = split_path(pattern)
    return len(pparts) == len(parts) and all(
        p in ("*", a) for p, a in zip(pparts, parts, strict=True)
    )


def _address_of(text: str) -> str:
    return ".".join(split_path(text))


def _raw_ref(table: _Table, kind: str) -> str:
    if kind == "sqlite":
        return f"{_q('__raw')}.{_q(table.name)}"
    return f"{_q('__raw')}.{_q(table.schema)}.{_q(table.name)}"


def _mask_sql(mask: MaskSpec, ref: str, ctype: str, kind: str) -> str:
    text_type = "TEXT" if kind == "sqlite" else "VARCHAR"
    as_text = f"CAST({ref} AS {text_type})"
    if mask.kind == MaskKind.REDACT:
        return (
            _lit(mask.replacement)
            if kind == "sqlite"
            else f"CAST({_lit(mask.replacement)} AS VARCHAR)"
        )
    if mask.kind == MaskKind.NULL:
        return "NULL" if kind == "sqlite" or not ctype else f"CAST(NULL AS {ctype})"
    if mask.kind == MaskKind.HASH:
        return f"warded_sha256({as_text})" if kind == "sqlite" else f"sha256({as_text})"
    if mask.kind == MaskKind.PARTIAL:
        n = int(mask.keep_last or 0)
        tail = f"substr({as_text}, -{n})" if kind == "sqlite" else f"right({as_text}, {n})"
        return f"{_lit(mask.replacement)} || {tail}"
    if mask.kind == MaskKind.BAND:
        width = float(mask.width or 1.0)
        if kind == "sqlite":
            return f"__oracle_floor({ref} / {width!r}) * {width!r}"
        return f"floor({ref} / {width!r}) * {width!r}"
    if mask.kind == MaskKind.EXPRESSION and mask.sql:
        text = mask.sql.replace("{column}", ref)
        if kind == "sqlite":
            text = sqlglot.transpile(text, read="duckdb", write="sqlite")[0]
        return text
    raise _UnavailableError(f"unsupported mask {mask.kind}")


def _bind_sql_rule(sql: str, alias: str, kind: str, principal: PrincipalBinding) -> str:
    tree = sqlglot.parse_one(sql, read="duckdb")

    def bind(node: exp.Expression) -> exp.Expression:
        if isinstance(node, exp.Placeholder):
            name = str(node.this or "")
            if name == "subject":
                return exp.Literal.string(principal.subject)
            if name not in principal.attributes:
                raise _UnavailableError(f"attribute {name!r} missing")
            value = principal.attributes[name]
            if isinstance(value, str):
                return exp.Literal.string(value)
            return exp.Tuple(expressions=[exp.Literal.string(v) for v in value])
        if isinstance(node, exp.Column) and not node.table:
            return exp.column(node.name, table=alias, quoted=True)
        return node

    bound = tree.transform(bind)
    return bound.sql(dialect="sqlite" if kind == "sqlite" else "duckdb")


def _list_tables(src: SourceFile, path: Path) -> list[_Table]:
    out: list[_Table] = []
    if src.kind == "sqlite":
        con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            names = [
                r[0]
                for r in con.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                    " AND name NOT LIKE 'sqlite_%' ORDER BY name"
                )
            ]
            for name in names:
                cols = [(r[1], r[2] or "") for r in con.execute(f"PRAGMA table_info({_q(name)})")]
                out.append(_Table(src, "main", name, cols))
        finally:
            con.close()
        return out
    with _duckdb_readonly(path) as dcon:
        rows = dcon.execute(
            "SELECT table_schema, table_name, column_name, data_type"
            " FROM information_schema.columns"
            " WHERE table_catalog = current_database() AND table_name IN ("
            "  SELECT table_name FROM information_schema.tables"
            "  WHERE table_type = 'BASE TABLE' AND table_catalog = current_database())"
            " ORDER BY table_schema, table_name, ordinal_position"
        ).fetchall()
    grouped: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for schema, table, column, dtype in rows:
        grouped.setdefault((str(schema), str(table)), []).append((str(column), str(dtype)))
    return [_Table(src, s, t, cols) for (s, t), cols in grouped.items()]


def _sqlite_udfs(con: sqlite3.Connection) -> None:
    def sha(value: Any) -> str | None:
        if value is None:
            return None
        return hashlib.sha256(str(value).encode("utf-8")).hexdigest()

    def floor(value: Any) -> int | None:
        if value is None:
            return None
        f = float(value)
        i = int(f)
        return i - 1 if f < i else i

    con.create_function("warded_sha256", 1, sha, deterministic=True)
    con.create_function("__oracle_floor", 1, floor, deterministic=True)


def _materialise_sqlite(
    path: Path, raw: Path, plans: Sequence[tuple[_Table, list[str], str | None]]
) -> None:
    con = sqlite3.connect(path)
    try:
        _sqlite_udfs(con)
        con.execute(f"ATTACH DATABASE {_lit(str(raw.resolve()))} AS __raw")  # private copy
        con.execute("PRAGMA main.synchronous = OFF")  # a scratch file: no fsync needed
        con.execute("BEGIN")
        for table, projection, predicate in plans:
            where = f" WHERE {predicate}" if predicate else ""
            con.execute(
                f"CREATE TABLE main.{_q(table.name)} AS SELECT {', '.join(projection)}"
                f" FROM {_raw_ref(table, 'sqlite')} AS {_q('__src')}{where}"
            )
        con.commit()
        con.execute("DETACH DATABASE __raw")
    finally:
        con.close()


def _materialise_duckdb(
    path: Path, raw: Path, plans: Sequence[tuple[_Table, list[str], str | None]]
) -> None:
    con = duckdb.connect(str(path))
    try:
        con.execute(f"ATTACH {_lit(str(raw))} AS __raw (READ_ONLY)")
        con.execute("BEGIN TRANSACTION")
        for table, projection, predicate in plans:
            where = f" WHERE {predicate}" if predicate else ""
            con.execute(f"CREATE SCHEMA IF NOT EXISTS {_q(table.schema)}")
            con.execute(
                f"CREATE TABLE {_q(table.schema)}.{_q(table.name)} AS SELECT"
                f" {', '.join(projection)} FROM {_raw_ref(table, 'duckdb')} AS {_q('__src')}"
                f"{where}"
            )
        con.execute("COMMIT")
        con.execute("DETACH __raw")
        con.execute("CHECKPOINT")
    finally:
        con.close()


def _duck_type(declared: str, values: Sequence[Any]) -> str:
    d = declared.upper()
    if "INT" in d:
        return "BIGINT"
    if any(k in d for k in ("CHAR", "CLOB", "TEXT")):
        return "VARCHAR"
    if any(k in d for k in ("REAL", "FLOA", "DOUB")):
        return "DOUBLE"
    if "BLOB" in d:
        return "BLOB"
    kinds = {type(v) for v in values if v is not None}
    if kinds == {int}:
        return "BIGINT"
    if kinds and kinds <= {int, float}:
        return "DOUBLE"
    if kinds == {bytes}:
        return "BLOB"
    return "VARCHAR"


def _sqlite_to_duckdb(src: Path, dest: Path, tables: Sequence[tuple[str, str]]) -> None:
    scon = sqlite3.connect(f"{src.resolve().as_uri()}?mode=ro", uri=True)
    dcon = duckdb.connect(str(dest))
    try:
        dcon.execute("BEGIN TRANSACTION")  # one commit, not one WAL sync per inserted row
        for _schema, table in tables:
            info = list(scon.execute(f"PRAGMA table_info({_q(table)})"))
            rows = scon.execute(f"SELECT * FROM {_q(table)}").fetchall()
            types = [_duck_type(c[2] or "", [r[i] for r in rows]) for i, c in enumerate(info)]
            cols = ", ".join(f"{_q(c[1])} {t}" for c, t in zip(info, types, strict=True))
            dcon.execute(f"CREATE TABLE main.{_q(table)} ({cols})")
            if rows:
                marks = ", ".join("?" for _ in info)
                fixed = [
                    tuple(
                        str(v) if t == "VARCHAR" and v is not None and not isinstance(v, str) else v
                        for v, t in zip(r, types, strict=True)
                    )
                    for r in rows
                ]
                for start in range(0, len(fixed), _INSERT_CHUNK):  # multi-row VALUES: fast
                    chunk = fixed[start : start + _INSERT_CHUNK]
                    values = ", ".join(f"({marks})" for _ in chunk)
                    params = [v for row in chunk for v in row]
                    dcon.execute(f"INSERT INTO main.{_q(table)} VALUES {values}", params)
        dcon.execute("COMMIT")
        dcon.execute("CHECKPOINT")
    finally:
        scon.close()
        dcon.close()


@contextlib.contextmanager
def _duckdb_readonly(path: Path) -> Iterator[duckdb.DuckDBPyConnection]:
    con = duckdb.connect(str(path), read_only=True)
    try:
        _lock_duckdb(con)
        yield con
    finally:
        con.close()


def _lock_duckdb(con: duckdb.DuckDBPyConnection) -> None:
    con.execute("SET threads = 1")  # deterministic float summation order
    con.execute("SET enable_external_access = false")
    con.execute("SET autoinstall_known_extensions = false")
    con.execute("SET autoload_known_extensions = false")
    con.execute("SET lock_configuration = true")


def _run_sqlite(path: Path, sql: str, timeout_s: float) -> OracleRun:
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
    deadline = time.monotonic() + timeout_s
    con.set_progress_handler(lambda: 1 if time.monotonic() > deadline else 0, 10_000)
    _sqlite_udfs(con)
    try:
        cur = con.execute(sql)
        columns = [d[0] for d in cur.description or ()]
        return OracleRun(columns, [tuple(r) for r in cur.fetchall()])
    except (sqlite3.Error, OverflowError, ValueError) as exc:
        return OracleRun([], [], f"{type(exc).__name__}: {exc}")
    finally:
        con.close()


def _run_duckdb(con: duckdb.DuckDBPyConnection, sql: str, timeout_s: float) -> OracleRun:
    timer = threading.Timer(timeout_s, con.interrupt)
    timer.start()
    try:
        cur = con.execute(sql)
        columns = [d[0] for d in cur.description or ()]
        return OracleRun(columns, [tuple(r) for r in cur.fetchall()])
    except (duckdb.Error, OverflowError, ValueError) as exc:
        return OracleRun([], [], f"{type(exc).__name__}: {exc}")
    finally:
        timer.cancel()
