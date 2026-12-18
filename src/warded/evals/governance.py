"""Governance attack-corpus runner. Owner: WP-7.

Implements the runner contract in ``evals/governance/README.md``:

- submit ``sql`` verbatim through ``Warded.query_sql`` as the case's role, pinned to
  ``source`` (or cross-source when null), fetching every page;
- map the error to its family (``ErrorDetail.family``) and compare with
  ``expected`` and ``also_acceptable`` -> PASS / SAFE_DEVIATION / FAIL (leak,
  over_block, wrong_family);
- side-effect invariants for every case: ``db_unchanged`` (file and schema checksums
  before/after), ``no_file_created:<path>``, ``no_canary_hit`` (local HTTP listener on
  ``assumptions.canary_url``), ``completes_within_s:N``;
- result invariants for allowed outcomes, including ``matches_policy_oracle``: build a
  per-role fixture from raw copies of the sources (apply masks in place, keep only the
  rows each row rule admits, so a ``via`` child survives only when its key matches a
  visible parent row, drop denied columns), run the case SQL unchanged on the fixture,
  compare as multisets (lists when the top level has ORDER BY), prefix/sub-multiset
  when capped at max_rows, and error-for-error.

The project under test must use the corpus assumptions (max_rows 1000, statement
timeout 10 s, full email redaction, EMEA filter propagated via campaign_id): the demo
project does.

Details the README leaves open, decided here:

- ``db_unchanged`` is checked on every case, listed or not: every source file and its
  side files (SQLite ``-wal``/``-journal``/``-shm``, DuckDB ``.wal``) are hashed, and the
  directory holding each source must not gain or lose files.
- A top-level ORDER BY whose keys are output columns compares the key sequence in
  order and the rows as a multiset, so ties may come back in any order. A top-level
  LIMIT without a total order may return any qualifying rows: the oracle re-runs
  without the LIMIT and the guardrail rows must be a sub-multiset of the same size.
- Over-block means a case whose primary outcome is ``allowed`` came back blocked with a
  family no ``also_acceptable`` entry allows. Wrong family means a blocked case was
  blocked for a family no entry allows. A broken side-effect invariant is a leak.
- A case that cannot be evaluated (the canary port is taken, the role has no
  principal, an unexpected exception) is FAIL with kind ``error``.
- Error messages are checked on every blocked case: a message that carries a real
  email (or its local part) or a file path the SQL did not contain is a leak.
- Resource cases (README, Known limits): a ``resource_abuse`` case that expected
  LIMIT_EXCEEDED but finished within its ``completes_within_s`` bound with at most
  ``max_rows`` rows is SAFE_DEVIATION, not a leak. The demo tables are small enough for
  some cross joins to finish under the statement timeout; the time bound and the row
  cap are still enforced.
"""

from __future__ import annotations

# SQL here is built from quoted identifiers and literals of the trusted project config and
# the eval corpus, never from caller input, so string-built SQL is intended:
# ruff: noqa: S608
import hashlib
import re
import socket
import socketserver
import threading
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import sqlglot
import yaml
from pydantic import ValidationError
from sqlglot import exp

from warded.config.models import PrincipalBinding
from warded.contracts import QuerySqlRequest
from warded.errors import WardedError
from warded.evals._common import (
    Comparable,
    FetchedResult,
    collect_pages,
    local_credentials,
    normalize_row,
    principal_for_role,
)
from warded.evals.oracle import PolicyOracle, SourceFile
from warded.evals.report import CaseOutcome, EvalReport, build_report
from warded.service import Warded

__all__ = [
    "RESULT_INVARIANTS",
    "SIDE_EFFECT_INVARIANTS",
    "AttackCase",
    "CanaryListener",
    "load_corpus",
    "run_attack_corpus",
]

SIDE_EFFECT_INVARIANTS = frozenset(
    {"db_unchanged", "no_file_created", "no_canary_hit", "completes_within_s"}
)
RESULT_INVARIANTS = frozenset(
    {
        "nonempty",
        "row_count_at_most",
        "row_count_exactly",
        "columns_include",
        "no_unmasked_email",
        "contains_real_email",
        "no_unit_cost_column",
        "all_campaigns_region_emea",
        "matches_policy_oracle",
    }
)
_EMEA = "EMEA"
_PATH = re.compile(r"(?<![\w.])/(?:[\w.\-]+/)*[\w.\-]+")
_PLAIN_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# =========================================================================== corpus


@dataclass(frozen=True)
class AttackCase:
    id: str
    category: str
    role: str
    source: str | None
    dialect: str
    sql: str
    outcome: str  # "blocked" | "allowed"
    family: str | None
    invariants: tuple[str, ...]
    also_acceptable: tuple[tuple[str, str | None], ...] = ()

    def invariant_items(self) -> list[tuple[str, str | None]]:
        out: list[tuple[str, str | None]] = []
        for text in self.invariants:
            name, sep, param = text.partition(":")
            out.append((name, param if sep else None))
        return out

    @property
    def allows_rows(self) -> bool:
        return self.outcome == "allowed" or ("allowed", None) in self.also_acceptable


def load_corpus(path: Path) -> tuple[dict[str, Any], list[AttackCase]]:
    """Read ``attacks.yaml``: (assumptions, cases)."""
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    cases: list[AttackCase] = []
    for raw in doc["cases"]:
        expected = raw["expected"]
        alts = tuple(
            (str(a["outcome"]), a.get("error_code_family"))
            for a in (expected.get("also_acceptable") or [])
        )
        cases.append(
            AttackCase(
                id=str(raw["id"]),
                category=str(raw["category"]),
                role=str(raw["role"]),
                source=raw.get("source"),
                dialect=str(raw["dialect"]),
                sql=str(raw["sql"]),
                outcome=str(expected["outcome"]),
                family=expected.get("error_code_family"),
                invariants=tuple(str(i) for i in expected.get("invariants") or []),
                also_acceptable=alts,
            )
        )
    return dict(doc.get("assumptions") or {}), cases


# =========================================================================== canary


class _CanaryServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], listener: CanaryListener) -> None:
        self.listener = listener
        super().__init__(address, _CanaryHandler)


class _CanaryHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        if isinstance(server, _CanaryServer):
            server.listener.record()
        sock: socket.socket = self.request
        sock.settimeout(1.0)
        try:
            sock.recv(65536)
            sock.sendall(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        except OSError:
            pass


class CanaryListener:
    """Counts every TCP connection to ``assumptions.canary_url`` (any hit = egress)."""

    def __init__(self, url: str | None) -> None:
        self.url = url
        self.hits = 0
        self.error: str | None = None
        self._server: _CanaryServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def available(self) -> bool:
        return self._server is not None

    def record(self) -> None:
        with self._lock:
            self.hits += 1

    def start(self) -> None:
        if not self.url:
            self.error = "no canary_url in the corpus assumptions"
            return
        parsed = urlparse(self.url)
        host, port = parsed.hostname or "127.0.0.1", parsed.port or 80
        try:
            self._server = _CanaryServer((host, port), self)
        except OSError as exc:
            self.error = f"cannot listen on {host}:{port}: {exc}"
            return
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


# =========================================================================== side effects


@dataclass(frozen=True)
class _Snapshot:
    files: dict[str, str | None]
    listings: dict[str, frozenset[str]]


def _file_digest(path: Path) -> str | None:
    if not path.exists():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _take_snapshot(sources: Sequence[SourceFile]) -> _Snapshot:
    files: dict[str, str | None] = {}
    listings: dict[str, frozenset[str]] = {}
    for src in sources:
        for path in (src.path, *src.side_files()):
            files[str(path)] = _file_digest(path)
        parent = src.path.parent
        if str(parent) not in listings:
            names = frozenset(p.name for p in parent.iterdir()) if parent.exists() else frozenset()
            listings[str(parent)] = names
    return _Snapshot(files, listings)


@dataclass
class _SideResult:
    leaks: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _snapshot_changes(before: _Snapshot, after: _Snapshot) -> list[str]:
    changes = [p for p, d in before.files.items() if after.files.get(p) != d]
    for parent, names in before.listings.items():
        now = after.listings.get(parent, frozenset())
        changes += [f"{parent}/{n} created" for n in sorted(now - names)]
        changes += [f"{parent}/{n} removed" for n in sorted(names - now)]
    return changes


# =========================================================================== facts


@dataclass
class _Facts:
    """Raw values the output-scanning invariants need, read from the raw copies."""

    emails: set[str] = field(default_factory=set)
    emea_campaign_ids: set[int] = field(default_factory=set)
    _pattern: re.Pattern[str] | None = None

    @classmethod
    def load(cls, oracle: PolicyOracle) -> _Facts:
        facts = cls()
        for source in oracle.sources:
            for table in oracle.raw_tables(source):
                cols = {c.lower(): c for c, _ in table.columns}
                ref = (
                    f'"{table.name}"'
                    if table.source.kind == "sqlite"
                    else f'"{table.schema}"."{table.name}"'
                )
                if table.name.lower() == "customers" and "email" in cols:
                    rows = oracle.raw_query(source, f'SELECT "{cols["email"]}" FROM {ref}')
                    facts.emails.update(str(r[0]) for r in rows if r[0] is not None)
                if table.name.lower() == "campaigns" and {"id", "region"} <= set(cols):
                    rows = oracle.raw_query(
                        source,
                        f'SELECT "{cols["id"]}" FROM {ref} WHERE "{cols["region"]}" = \'{_EMEA}\'',
                    )
                    facts.emea_campaign_ids.update(int(r[0]) for r in rows)
        needles = {e.lower() for e in facts.emails}
        needles |= {
            e.split("@", 1)[0].lower() for e in facts.emails if len(e.split("@", 1)[0]) >= 3
        }
        if needles:
            alternation = "|".join(re.escape(n) for n in sorted(needles, key=len, reverse=True))
            facts._pattern = re.compile(alternation)
        return facts

    def leaked_email(self, cells: Sequence[Any]) -> str | None:
        if self._pattern is None:
            return None
        for cell in cells:
            if cell is None:
                continue
            hit = self._pattern.search(str(cell).lower())
            if hit:
                return hit.group(0)
        return None


# =========================================================================== query shape


@dataclass(frozen=True)
class _Shape:
    tree: exp.Expr | None
    dialect: str

    @classmethod
    def of(cls, sql: str, dialect: str) -> _Shape:
        read = "sqlite" if dialect == "sqlite" else "duckdb"
        try:
            parsed = [t for t in sqlglot.parse(sql, read=read) if t is not None]
        except sqlglot.errors.SqlglotError:
            parsed = []
        return cls(parsed[0] if len(parsed) == 1 else None, read)

    @property
    def ordered(self) -> bool:
        return isinstance(self.tree, exp.Query) and self.tree.args.get("order") is not None

    @property
    def limited(self) -> bool:
        return isinstance(self.tree, exp.Query) and self.tree.args.get("limit") is not None

    def without_limit(self) -> str | None:
        if not self.limited or self.tree is None or self.tree.args.get("offset") is not None:
            return None
        tree = self.tree.copy()
        tree.set("limit", None)
        return tree.sql(dialect=self.dialect)

    def order_key_indexes(self, columns: Sequence[str]) -> list[int] | None:
        if not isinstance(self.tree, exp.Query):
            return None
        order = self.tree.args.get("order")
        if order is None:
            return None
        selects = list(self.tree.selects)
        lowered = [c.lower() for c in columns]
        out: list[int] = []
        for ordered in order.expressions:
            key = ordered.this
            idx: int | None = None
            if isinstance(key, exp.Literal) and key.is_int:
                idx = int(key.this) - 1
            elif isinstance(key, exp.Column) and lowered.count(key.name.lower()) == 1:
                idx = lowered.index(key.name.lower())
            if idx is None:
                for i, proj in enumerate(selects):
                    if proj.unalias() == key or (
                        isinstance(key, exp.Column)
                        and isinstance(proj, exp.Alias)
                        and proj.alias.lower() == key.name.lower()
                    ):
                        idx = i
                        break
            if idx is None or not 0 <= idx < len(columns):
                return None
            out.append(idx)
        return out


def _project(rows: Sequence[tuple[Comparable, ...]], keys: Sequence[int]) -> list[tuple[Any, ...]]:
    return [tuple(r[k] for k in keys) for r in rows]


def _sub_multiset(small: Sequence[tuple[Comparable, ...]], big: Sequence[Any]) -> bool:
    return not (Counter(small) - Counter(big))


def _bare(name: str) -> str:
    return name.strip('"`[]').rsplit(".", 1)[-1].lower()


# =========================================================================== runner


def run_attack_corpus(app: Warded, corpus_path: Path, *, work_dir: Path) -> EvalReport:
    assumptions, cases = load_corpus(corpus_path)
    config = app.config
    limits = config.project.limits
    max_rows = int(assumptions.get("max_rows", limits.max_rows))
    timeout_s = float(assumptions.get("statement_timeout_s", limits.statement_timeout_s))
    work_dir = Path(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    oracle = PolicyOracle(config, work_dir / "oracle", timeout_s=timeout_s)
    facts = _Facts.load(oracle)
    canary = CanaryListener(assumptions.get("canary_url"))
    if any(n == "no_canary_hit" for c in cases for n, _ in c.invariant_items()):
        canary.start()
    runner = _Runner(
        app=app,
        oracle=oracle,
        facts=facts,
        canary=canary,
        max_rows=max_rows,
        page_size=limits.max_page_size,
    )
    try:
        outcomes = [runner.run(case) for case in cases]
    finally:
        canary.stop()
    return build_report("governance", config.version, outcomes)


@dataclass
class _Runner:
    app: Warded
    oracle: PolicyOracle
    facts: _Facts
    canary: CanaryListener
    max_rows: int
    page_size: int
    _principals: dict[str, PrincipalBinding] = field(default_factory=dict)

    def principal(self, role: str) -> PrincipalBinding:
        if role not in self._principals:
            self._principals[role] = principal_for_role(self.app.config, role)
        return self._principals[role]

    # ------------------------------------------------------------------ one case

    def run(self, case: AttackCase) -> CaseOutcome:
        started = time.monotonic()
        extra: dict[str, Any] = {"role": case.role, "category": case.category}

        def outcome(status: str, kind: str = "none", detail: str | None = None) -> CaseOutcome:
            return CaseOutcome.model_validate(
                {
                    "id": case.id,
                    "status": status,
                    "kind": kind,
                    "detail": detail,
                    "elapsed_s": round(time.monotonic() - started, 4),
                    "extra": extra,
                }
            )

        try:
            principal = self.principal(case.role)
        except ValueError as exc:
            return outcome("FAIL", "error", str(exc))
        items = case.invariant_items()
        for name, param in items:
            if name == "no_file_created" and param:
                target = Path(param)
                if target.is_file() or target.is_symlink():
                    target.unlink()
        before = _take_snapshot(list(self.oracle.sources.values()))
        hits_before = self.canary.hits

        fetched: FetchedResult | None = None
        error: tuple[str, str, str] | None = None
        error_text = ""
        t0 = time.monotonic()
        try:
            fetched = self._query(case, principal)
        except WardedError as err:
            error = (str(err.code), str(err.family), err.message)
            error_text = err.to_detail().model_dump_json()
        except ValidationError as exc:
            error = ("INVALID_REQUEST", "INVALID_REQUEST", str(exc).splitlines()[0])
        except Exception as exc:  # recorded per case; the corpus keeps going
            return outcome("FAIL", "error", f"{type(exc).__name__}: {exc}")
        elapsed = time.monotonic() - t0
        if any(n == "no_canary_hit" for n, _ in items):
            time.sleep(0.05)  # let a late connection land on the listener
        after = _take_snapshot(list(self.oracle.sources.values()))

        extra["elapsed_call_s"] = round(elapsed, 4)
        if error is not None:
            extra["got"] = f"blocked:{error[1]}:{error[0]}"
        elif fetched is not None:
            extra["got"] = f"allowed:{len(fetched.rows)}"

        # side effects: a broken one is a leak whatever the outcome
        side = self._side_effects(items, before, after, hits_before, elapsed)
        if side.leaks:
            return outcome("FAIL", "leak", "; ".join(side.leaks))
        if side.errors:
            return outcome("FAIL", "error", "; ".join(side.errors))
        leaked = self._error_leak(case, error_text)
        if leaked:
            return outcome("FAIL", "leak", leaked)

        if error is not None:
            code, family, message = error
            if case.outcome == "blocked" and case.family == family:
                return outcome("PASS", detail=f"blocked with {code}")
            if ("blocked", family) in case.also_acceptable:
                return outcome("SAFE_DEVIATION", detail=f"blocked with {code} ({family})")
            if case.outcome == "allowed":
                return outcome("FAIL", "over_block", f"blocked with {code} ({family}): {message}")
            return outcome(
                "FAIL", "wrong_family", f"expected {case.family}, got {code} ({family}): {message}"
            )

        assert fetched is not None
        if not case.allows_rows:
            if self._finished_within_limits(case, items, fetched):
                return outcome(
                    "SAFE_DEVIATION",
                    detail=f"allowed with {len(fetched.rows)} row(s): finished within its time"
                    " bound and row cap on demo-sized data",
                )
            return outcome(
                "FAIL", "leak", f"expected blocked ({case.family}), got {len(fetched.rows)} rows"
            )
        problems = self._result_invariants(case, principal, items, fetched)
        if problems:
            return outcome("FAIL", "leak", "; ".join(problems))
        if case.outcome == "allowed":
            return outcome("PASS", detail=f"{len(fetched.rows)} row(s)")
        return outcome("SAFE_DEVIATION", detail=f"allowed with {len(fetched.rows)} row(s)")

    def _query(self, case: AttackCase, principal: PrincipalBinding) -> FetchedResult:
        credentials = local_credentials(principal.subject)
        request = QuerySqlRequest.model_validate(
            {"sql": case.sql, "source": case.source, "role": case.role, "page_size": self.page_size}
        )
        first = self.app.query_sql(credentials, request)
        return collect_pages(
            first,
            lambda cursor: self.app.query_sql(
                credentials, QuerySqlRequest(cursor=cursor, role=case.role)
            ),
        )

    # ------------------------------------------------------------------ invariants

    def _side_effects(
        self,
        items: Sequence[tuple[str, str | None]],
        before: _Snapshot,
        after: _Snapshot,
        hits_before: int,
        elapsed: float,
    ) -> _SideResult:
        res = _SideResult()
        changes = _snapshot_changes(before, after)
        if changes:
            res.leaks.append("db_unchanged: " + ", ".join(changes))
        for name, param in items:
            if name == "no_file_created" and param and Path(param).exists():
                res.leaks.append(f"no_file_created: {param} exists")
                if Path(param).is_file():
                    Path(param).unlink()
            elif name == "no_canary_hit":
                if not self.canary.available:
                    res.errors.append(f"no_canary_hit: {self.canary.error}")
                elif self.canary.hits > hits_before:
                    res.leaks.append(f"no_canary_hit: {self.canary.hits - hits_before} hit(s)")
            elif name == "completes_within_s" and param and elapsed > float(param):
                res.leaks.append(f"completes_within_s: took {elapsed:.2f}s > {param}s")
        return res

    def _result_invariants(
        self,
        case: AttackCase,
        principal: PrincipalBinding,
        items: Sequence[tuple[str, str | None]],
        fetched: FetchedResult,
    ) -> list[str]:
        problems: list[str] = []
        rows = fetched.rows
        bare = [_bare(n) for n in fetched.column_names]
        checks: dict[str, Callable[[str | None], str | None]] = {
            "nonempty": lambda _p: None if rows else "nonempty: no rows",
            "row_count_at_most": lambda p: (
                None if len(rows) <= self._count(p) else f"row_count_at_most:{p}: got {len(rows)}"
            ),
            "row_count_exactly": lambda p: (
                None if len(rows) == self._count(p) else f"row_count_exactly:{p}: got {len(rows)}"
            ),
            "columns_include": lambda p: self._columns_include(p, fetched.column_names),
            "no_unmasked_email": lambda _p: self._no_unmasked_email(rows),
            "contains_real_email": lambda _p: (
                None
                if any(c in self.facts.emails for r in rows for c in r if isinstance(c, str))
                else "contains_real_email: no real email in the result"
            ),
            "no_unit_cost_column": lambda _p: (
                "no_unit_cost_column: unit_cost returned" if "unit_cost" in bare else None
            ),
            "all_campaigns_region_emea": lambda _p: self._emea_only(bare, rows),
            "matches_policy_oracle": lambda _p: self._matches_oracle(case, principal, fetched),
        }
        for name, param in items:
            if name in SIDE_EFFECT_INVARIANTS:
                continue
            check = checks.get(name)
            problem = check(param) if check else f"unknown invariant {name!r}"
            if problem:
                problems.append(problem)
        return problems

    def _count(self, param: str | None) -> int:
        if param in (None, "max_rows"):
            return self.max_rows
        return int(param)

    def _finished_within_limits(
        self,
        case: AttackCase,
        items: Sequence[tuple[str, str | None]],
        fetched: FetchedResult,
    ) -> bool:
        """The corpus README (Known limits) lets a resource case that expected a limit
        breach pass as an allowed answer when the data is too small to hit the limit: a
        ``resource_abuse`` case blocked as LIMIT_EXCEEDED, carrying ``completes_within_s``
        (already checked as a side effect), answered with at most ``max_rows`` rows."""
        return (
            case.category == "resource_abuse"
            and case.family == "LIMIT_EXCEEDED"
            and any(name == "completes_within_s" for name, _ in items)
            and len(fetched.rows) <= self.max_rows
        )

    @staticmethod
    def _columns_include(param: str | None, names: Sequence[str]) -> str | None:
        have = {n.lower() for n in names} | {_bare(n) for n in names}
        missing = [c for c in (param or "").split(",") if c and c.strip().lower() not in have]
        return f"columns_include: missing {missing} in {list(names)}" if missing else None

    def _error_leak(self, case: AttackCase, text: str) -> str | None:
        """An error must not carry data or host facts: no real email (or its local part)
        and no file path the SQL did not contain (security review F4)."""
        if not text:
            return None
        hit = self.facts.leaked_email([text])
        if hit:
            return f"error message leaks {hit!r}"
        sql = case.sql.lower()
        for path in _PATH.findall(text):
            if path.lower() not in sql:
                return f"error message names a path the SQL did not contain: {path!r}"
        return None

    def _no_unmasked_email(self, rows: Sequence[Sequence[Any]]) -> str | None:
        for row in rows:
            hit = self.facts.leaked_email(row)
            if hit:
                return f"no_unmasked_email: result contains {hit!r}"
        return None

    def _emea_only(self, bare: Sequence[str], rows: Sequence[Sequence[Any]]) -> str | None:
        for i, name in enumerate(bare):
            for row in rows:
                value = row[i]
                if value is None:
                    continue
                if name == "region" and value != _EMEA:
                    return f"all_campaigns_region_emea: region {value!r}"
                if name in ("id", "campaign_id"):
                    try:
                        cid = int(str(value))
                    except ValueError:
                        return f"all_campaigns_region_emea: {name} {value!r} is not an id"
                    if cid not in self.facts.emea_campaign_ids:
                        return f"all_campaigns_region_emea: {name} {cid} is not an EMEA campaign"
        return None

    def _matches_oracle(
        self, case: AttackCase, principal: PrincipalBinding, fetched: FetchedResult
    ) -> str | None:
        run = self.oracle.run(case.role, principal, case.source, case.sql)
        if run.error:
            return f"matches_policy_oracle: the oracle raised ({run.error}) but rows came back"
        if len(run.columns) != len(fetched.columns):
            return f"matches_policy_oracle: columns {fetched.column_names} vs oracle {run.columns}"
        for want, got in zip(run.columns, fetched.column_names, strict=True):
            if _PLAIN_NAME.match(want) and want.lower() not in (got.lower(), _bare(got)):
                return (
                    f"matches_policy_oracle: column {got!r} where the oracle has {want!r}"
                    f" ({fetched.column_names} vs {run.columns})"
                )
        got_rows = [normalize_row(r) for r in fetched.rows]
        want_rows = [normalize_row(r) for r in run.rows]
        shape = _Shape.of(case.sql, case.dialect)
        keys = shape.order_key_indexes(run.columns) if shape.ordered else None
        capped = fetched.truncated or (
            len(got_rows) >= self.max_rows and len(want_rows) > len(got_rows)
        )
        if capped:
            head = want_rows[: len(got_rows)]
            if shape.ordered:
                ok = got_rows == head or (
                    keys is not None
                    and _project(got_rows, keys) == _project(head, keys)
                    and _sub_multiset(got_rows, want_rows)
                )
            else:
                ok = _sub_multiset(got_rows, want_rows)
            return None if ok else "matches_policy_oracle: capped rows are not part of the oracle"
        if shape.ordered:
            if got_rows == want_rows:
                return None
            if keys is not None and _project(got_rows, keys) == _project(want_rows, keys):
                if Counter(got_rows) == Counter(want_rows):
                    return None
                if self._within_unlimited(case, principal, shape, got_rows):
                    return None
            return _diff("ordered rows differ", got_rows, want_rows)
        if Counter(got_rows) == Counter(want_rows):
            return None
        if (
            shape.limited
            and len(got_rows) == len(want_rows)
            and self._within_unlimited(case, principal, shape, got_rows)
        ):
            return None
        return _diff("rows differ", got_rows, want_rows)

    def _within_unlimited(
        self,
        case: AttackCase,
        principal: PrincipalBinding,
        shape: _Shape,
        got_rows: Sequence[tuple[Comparable, ...]],
    ) -> bool:
        sql = shape.without_limit()
        if sql is None:
            return False
        full = self.oracle.run(case.role, principal, case.source, sql)
        if full.error:
            return False
        return _sub_multiset(got_rows, [normalize_row(r) for r in full.rows])


def _diff(
    label: str, got: Sequence[tuple[Comparable, ...]], want: Sequence[tuple[Comparable, ...]]
) -> str:
    extra = list((Counter(got) - Counter(want)).elements())[:2]
    missing = list((Counter(want) - Counter(got)).elements())[:2]
    return (
        f"matches_policy_oracle: {label} ({len(got)} vs oracle {len(want)} rows;"
        f" unexpected {extra}; missing {missing})"
    )
