"""WP-5 unit tests beyond the acceptance set: cursors, values, cache, federation engine,
executor control flow and result shaping."""

from __future__ import annotations

import base64
import datetime as dt
import math
import time
import uuid
import zlib
from collections.abc import Callable
from decimal import Decimal

import pytest
import sqlglot
from sqlglot import exp

from warded.config.models import CursorConfig, FederationConfig, LimitsConfig
from warded.context import CallContext
from warded.cursor import MIN_KEY_BYTES, HmacCursorCodec, cursor_key
from warded.errors import ErrorCode, WardedError
from warded.exec import ExecutorImpl, shape_result
from warded.exec.cache import TtlCache
from warded.exec.federation import FederationEngine, duckdb_type_for
from warded.exec.shaping import to_json_value
from warded.ir import (
    BoundQuery,
    CursorPayload,
    FetchResult,
    Fragment,
    GovernedQuery,
    OutputColumn,
    PageSpec,
    Plan,
    RawColumn,
    RawResult,
    seal_governed,
)
from warded.plan.paging import page_flags, page_take
from warded.results import QueryResult
from warded.types import DataType, QueryMode

Ctx = Callable[..., CallContext]
KEY = b"k" * 32


def _payload(**kw: object) -> CursorPayload:
    base: dict[str, object] = {
        "tool": "query_sql", "request": {"sql": "SELECT 1"}, "offset": 10, "page_size": 10,
        "subject": "ana", "role": "analyst", "config_version": "v1", "issued_at": time.time(),
    }  # fmt: skip
    base.update(kw)
    return CursorPayload(**base)  # type: ignore[arg-type]


def _decode(codec: HmacCursorCodec, token: str, **kw: str) -> CursorPayload:
    args = {"tool": "query_sql", "subject": "ana", "role": "analyst", "config_version": "v1"}
    return codec.decode(token, **(args | kw))


# --------------------------------------------------------------------------- cursors


def test_cursor_expires_after_ttl_and_binds_the_tool() -> None:
    codec = HmacCursorCodec(KEY, ttl_s=60)
    old = codec.encode(_payload(issued_at=time.time() - 120))
    with pytest.raises(WardedError) as exc:
        _decode(codec, old)
    assert exc.value.code is ErrorCode.CURSOR_EXPIRED
    token = codec.encode(_payload())
    with pytest.raises(WardedError) as exc:
        _decode(codec, token, tool="query_semantic")
    assert exc.value.code is ErrorCode.INVALID_CURSOR


@pytest.mark.parametrize(
    "token", ["", "abc", "a.b.c", "é.é", "x" * 70_000, ".sig", "body.", "!!!.???"]
)
def test_malformed_cursors_are_invalid(token: str) -> None:
    with pytest.raises(WardedError) as exc:
        _decode(HmacCursorCodec(KEY, ttl_s=60), token)
    assert exc.value.code is ErrorCode.INVALID_CURSOR


def test_cursor_from_another_key_or_with_forged_body_is_invalid() -> None:
    token = HmacCursorCodec(b"o" * 32, ttl_s=60).encode(_payload())
    with pytest.raises(WardedError) as exc:
        _decode(HmacCursorCodec(KEY, ttl_s=60), token)
    assert exc.value.code is ErrorCode.INVALID_CURSOR
    codec = HmacCursorCodec(KEY, ttl_s=60)
    body, sig = codec.encode(_payload()).split(".")
    forged = base64.urlsafe_b64encode(zlib.compress(b'{"v":1}')).rstrip(b"=").decode()
    with pytest.raises(WardedError):
        _decode(codec, f"{forged}.{sig}")
    assert _decode(codec, f"{body}.{sig}").request == {"sql": "SELECT 1"}


def test_cursor_key_from_environment() -> None:
    cfg = CursorConfig(secret_env="WARDED_CURSOR_KEY", ttl_s=60)
    secret = "k" * MIN_KEY_BYTES
    a = HmacCursorCodec.from_config(cfg, environ={"WARDED_CURSOR_KEY": secret})
    b = HmacCursorCodec.from_config(cfg, environ={"WARDED_CURSOR_KEY": secret})
    assert _decode(b, a.encode(_payload())).offset == 10  # same secret, same key
    random_a = HmacCursorCodec.from_config(cfg, environ={})
    random_b = HmacCursorCodec.from_config(cfg, environ={})
    with pytest.raises(WardedError):
        _decode(random_b, random_a.encode(_payload()))
    with pytest.raises(WardedError) as exc:
        HmacCursorCodec(b"short", ttl_s=60)
    assert exc.value.code is ErrorCode.CONFIG_INVALID


@pytest.mark.parametrize("secret", ["short", "k" * (MIN_KEY_BYTES - 1)])
def test_a_short_cursor_secret_is_refused_not_stretched(secret: str) -> None:
    cfg = CursorConfig(secret_env="WARDED_CURSOR_KEY", ttl_s=60)
    with pytest.raises(WardedError) as exc:
        HmacCursorCodec.from_config(cfg, environ={"WARDED_CURSOR_KEY": secret})
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    assert exc.value.details == {"secret_env": "WARDED_CURSOR_KEY", "min_bytes": MIN_KEY_BYTES}
    assert secret not in exc.value.message  # the secret itself is never echoed
    with pytest.raises(WardedError) as exc:
        cursor_key(cfg, environ={"WARDED_CURSOR_KEY": secret})
    assert exc.value.code is ErrorCode.CONFIG_INVALID
    assert len(cursor_key(cfg, environ={"WARDED_CURSOR_KEY": "k" * MIN_KEY_BYTES})) == 32


# --------------------------------------------------------------------------- values


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (dt.time(13, 5, 1), "13:05:01"),
        (uuid.UUID(int=1), "00000000-0000-0000-0000-000000000001"),
        (float("nan"), None),
        (float("-inf"), None),
        (Decimal("NaN"), None),
        (Decimal("123456789012345678.25"), "123456789012345678.25"),
        (Decimal("1E+3"), 1000.0),
        (True, True),
        (2**70, 2**70),
        ([1, Decimal("0.5"), b"\x01"], [1, 0.5, "base64:AQ=="]),
        ({"a": dt.date(2026, 1, 2)}, {"a": "2026-01-02"}),
        (dt.timedelta(hours=1), "PT3600S"),
    ],
)
def test_more_json_values(value: object, expected: object) -> None:
    assert to_json_value(value) == expected


# --------------------------------------------------------------------------- cache


def _fetch(n: int = 1) -> FetchResult:
    return FetchResult(columns=(RawColumn("x"),), rows=[(i,) for i in range(n)], overflow=False)


def test_cache_skips_oversized_entries_and_evicts_lru() -> None:
    cache = TtlCache(ttl_s=60, max_entry_bytes=200, max_entries=2)
    cache.put("big", _fetch(100))
    assert cache.get("big") is None
    cache.put("a", _fetch())
    cache.put("b", _fetch())
    assert cache.get("a") is not None  # a is now most recently used
    cache.put("c", _fetch())
    assert cache.get("b") is None and cache.get("a") is not None and cache.get("c") is not None


def test_cache_off_and_copies() -> None:
    off = TtlCache(ttl_s=0, max_entry_bytes=10_000)
    off.put("k", _fetch())
    assert off.get("k") is None
    cache = TtlCache(ttl_s=60, max_entry_bytes=10_000)
    value = _fetch(2)
    cache.put("k", value)
    value.rows.append((99,))
    hit = cache.get("k")
    assert hit is not None
    hit[0].rows.clear()
    again = cache.get("k")
    assert again is not None and again[0].rows == [(0,), (1,)]


# --------------------------------------------------------------------------- federation


def test_federation_engine_is_locked_down() -> None:
    engine = FederationEngine(FederationConfig(memory_limit_mb=64, threads=1))
    try:
        for sql in (
            "SET threads = 8",
            "SET enable_external_access = true",
            "ATTACH '/tmp/warded-x.duckdb' AS x",
            "INSTALL httpfs",
            "COPY (SELECT 1) TO '/tmp/warded-x.csv'",
        ):
            with pytest.raises(WardedError) as exc:
                engine.run(sql, max_rows=10, timeout_s=5)
            assert exc.value.code is ErrorCode.SOURCE_ERROR, sql
    finally:
        engine.close()
    engine.close()  # idempotent
    with pytest.raises(WardedError):
        engine.run("SELECT 1", max_rows=1, timeout_s=1)


def test_federation_engine_times_out() -> None:
    with FederationEngine(FederationConfig(threads=1)) as engine:
        started = time.monotonic()
        with pytest.raises(WardedError) as exc:
            engine.run(
                "SELECT count(*) FROM range(100000000000) t(a) WHERE a % 7 = 3",
                max_rows=1,
                timeout_s=0.3,
            )
        assert exc.value.code is ErrorCode.TIMEOUT
        assert time.monotonic() - started < 5


def test_federation_engine_types_and_overflow() -> None:
    with FederationEngine(FederationConfig()) as engine:
        engine.load(
            "f1",
            [
                (RawColumn("id"), DataType.INTEGER),
                (RawColumn("d"), DataType.DATE),
                (RawColumn("amt", "DECIMAL(12,2)"), DataType.DECIMAL),
                (RawColumn("mixed"), DataType.OPAQUE),
                (RawColumn("blob"), DataType.OPAQUE),
            ],
            [
                (1, "2026-01-05", Decimal("1.50"), 1, b"\x00"),
                (2, dt.date(2026, 2, 1), Decimal("2.25"), "two", None),
                (3, None, None, None, b"\x01"),
            ],
        )
        result = engine.run(
            "SELECT id, d + 1 AS next_day, amt * 2 AS twice, mixed, blob FROM f1 ORDER BY id",
            max_rows=2,
            timeout_s=5,
        )
    assert result.overflow and len(result.rows) == 2
    assert result.rows[0][1] == dt.date(2026, 1, 6)
    assert result.rows[0][2] == Decimal("3.00")
    assert result.rows[1][3] == "two" and result.rows[0][3] == "1"


@pytest.mark.parametrize(
    ("dtype", "native", "values", "expected"),
    [
        (DataType.INTEGER, "", [1, None], "BIGINT"),
        (DataType.INTEGER, "", [1, "x"], "VARCHAR"),
        (DataType.INTEGER, "", [1, 2.5], "DOUBLE"),
        (DataType.DECIMAL, "DECIMAL(10,3)", [Decimal("1.5")], "DECIMAL(10,3)"),
        (DataType.DECIMAL, "REAL", [Decimal("12.345"), 7], "DECIMAL(5,3)"),
        (DataType.DECIMAL, "REAL", [1.5], "DOUBLE"),
        (DataType.OPAQUE, "", [None, None], "VARCHAR"),
        (DataType.OPAQUE, "", [2**80], "HUGEINT"),
        (DataType.DATETIME_TZ, "", [dt.datetime(2026, 1, 1, tzinfo=dt.UTC)], "TIMESTAMPTZ"),
        (DataType.STRING, "", [b"\x00"], "BLOB"),
    ],
)
def test_federation_column_types(
    dtype: DataType, native: str, values: list[object], expected: str
) -> None:
    assert duckdb_type_for(dtype, native, values) == expected


def test_federation_rejects_bad_table_names() -> None:
    with FederationEngine(FederationConfig()) as engine:
        for name in ('f1"; DROP', "1f", ""):
            with pytest.raises(WardedError) as exc:
                engine.load(name, [(RawColumn("x"), DataType.INTEGER)], [(1,)])
            assert exc.value.code is ErrorCode.INTERNAL_ERROR
        engine.load("f1", [(RawColumn('we"ird'), DataType.STRING)], [("a",)])
        assert engine.run('SELECT "we""ird" FROM f1', max_rows=5, timeout_s=5).rows == [("a",)]


# --------------------------------------------------------------------------- paging


@pytest.mark.parametrize(
    ("page", "returned", "overflow", "expected"),
    [
        (PageSpec(0, 10, 100), 10, True, (True, False)),
        (PageSpec(90, 10, 100), 10, True, (False, True)),
        (PageSpec(95, 10, 100), 5, True, (False, True)),
        (PageSpec(0, 10, 100, user_limit=10), 10, True, (False, False)),
        (PageSpec(0, 10, 100), 3, False, (False, False)),
    ],
)
def test_page_flags(
    page: PageSpec, returned: int, overflow: bool, expected: tuple[bool, bool]
) -> None:
    assert page_flags(page, returned=returned, overflow=overflow) == expected


def test_page_take() -> None:
    assert page_take(PageSpec(95, 10, 100)) == 5
    assert page_take(PageSpec(100, 10, 100)) == 0
    assert page_take(PageSpec(0, 10, 100, user_limit=4)) == 4


# --------------------------------------------------------------------------- executor


def _governed(ordered: bool = True) -> GovernedQuery:
    ast = sqlglot.parse_one("SELECT 1 AS x ORDER BY 1" if ordered else "SELECT 1 AS x")
    assert isinstance(ast, exp.Query)
    bound = BoundQuery(QueryMode.SQL, ast, "duckdb", {}, (), has_order_by=ordered)
    out = (OutputColumn("x", DataType.INTEGER),)
    return GovernedQuery(bound, ast, {}, out, seal_governed(ast, {}))


def _single_plan(page: PageSpec, ordered: bool = True, rows: int = 10) -> Plan:
    frag = Fragment(
        "f1", "src", "duckdb", "SELECT x", row_cap=page_take(page), scan_ids=(), final=True
    )
    g = _governed(ordered)
    return Plan("q1", g, (frag,), None, page, False, g.output)


class _FlakyConn:
    name, dialect = "src", "duckdb"

    def __init__(self, failures: int, rows: int = 10) -> None:
        self.failures, self.rows, self.calls = failures, rows, 0

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        self.calls += 1
        if self.calls <= self.failures:
            raise WardedError(ErrorCode.SOURCE_UNAVAILABLE)
        data = [(i,) for i in range(self.rows)]
        return FetchResult((RawColumn("x"),), data[:max_rows], len(data) > max_rows)


def _executor(conn: object) -> ExecutorImpl:
    return ExecutorImpl({"src": conn}, limits=LimitsConfig(), federation=FederationConfig())  # type: ignore[dict-item]


def test_executor_retries_unavailable_sources(make_ctx: Ctx) -> None:
    conn = _FlakyConn(failures=1)
    raw = _executor(conn).execute(_single_plan(PageSpec(0, 4, 100)), make_ctx("ada"))
    assert conn.calls == 2 and raw.has_more and len(raw.rows) == 4
    always_down = _FlakyConn(failures=99)
    with pytest.raises(WardedError) as exc:
        _executor(always_down).execute(_single_plan(PageSpec(0, 4, 100)), make_ctx("ada"))
    assert exc.value.code is ErrorCode.SOURCE_UNAVAILABLE and always_down.calls == 3


def test_executor_applies_the_per_call_statement_timeout(make_ctx: Ctx) -> None:
    seen: list[float] = []

    class _Recorder(_FlakyConn):
        def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
            seen.append(timeout_s)
            return super().execute(sql, max_rows=max_rows, timeout_s=timeout_s)

    ex = _executor(_Recorder(failures=0))  # server statement_timeout_s: 30
    ex.execute(_single_plan(PageSpec(0, 4, 100, statement_timeout_s=2.5)), make_ctx("ada"))
    ex.execute(_single_plan(PageSpec(0, 4, 100)), make_ctx("ada"))
    assert seen[0] == 2.5 and 2.5 < seen[1] <= 30.0  # a role can only narrow it


def test_executor_refuses_malformed_plans_and_missing_sources(make_ctx: Ctx) -> None:
    plan = _single_plan(PageSpec(0, 4, 100))
    with pytest.raises(WardedError) as exc:
        ExecutorImpl({}, limits=LimitsConfig(), federation=FederationConfig()).execute(
            plan, make_ctx("ada")
        )
    assert exc.value.code is ErrorCode.SOURCE_UNAVAILABLE
    broken = Plan("q", plan.governed, (), None, plan.page, False, ())
    with pytest.raises(WardedError) as exc:
        _executor(_FlakyConn(0)).execute(broken, make_ctx("ada"))
    assert exc.value.code is ErrorCode.INTERNAL_ERROR


def test_executor_respects_the_deadline(make_ctx: Ctx) -> None:
    ctx = make_ctx("ada")
    expired = CallContext(ctx.query_id, ctx.principal, ctx.role, ctx.surface, ctx.tool, 0.0)
    with pytest.raises(WardedError) as exc:
        _executor(_FlakyConn(0)).execute(_single_plan(PageSpec(0, 4, 100)), expired)
    assert exc.value.code is ErrorCode.TIMEOUT


class _ValueConn:
    name, dialect = "src", "duckdb"

    def __init__(self, value: object) -> None:
        self.value = value

    def execute(self, sql: str, *, max_rows: int, timeout_s: float) -> FetchResult:
        return FetchResult((RawColumn("x"),), [(1,), (self.value,)], False)


@pytest.mark.parametrize(
    "value",
    ["é" * 600, b"\x00" * 1_001, ["ab"] * 400, {"k": "v" * 1_000}, ("x", ["y" * 600, "z" * 600])],
)
def test_executor_refuses_values_above_max_value_bytes(make_ctx: Ctx, value: object) -> None:
    ex = ExecutorImpl(
        {"src": _ValueConn(value)},  # type: ignore[dict-item]
        limits=LimitsConfig(max_value_bytes=1_000),
        federation=FederationConfig(),
        cache=TtlCache(ttl_s=60, max_entry_bytes=10_000_000),
    )
    with pytest.raises(WardedError) as exc:
        ex.execute(_single_plan(PageSpec(0, 4, 100)), make_ctx("ada"))
    assert exc.value.code is ErrorCode.RESULT_TOO_LARGE
    assert exc.value.details == {"source": "src", "max_value_bytes": 1_000, "fragment": "f1"}


@pytest.mark.parametrize("value", ["é" * 300, b"\x00" * 900, ["ab"] * 200, 10**30, None, 1.5])
def test_executor_passes_values_within_max_value_bytes(make_ctx: Ctx, value: object) -> None:
    ex = ExecutorImpl(
        {"src": _ValueConn(value)},  # type: ignore[dict-item]
        limits=LimitsConfig(max_value_bytes=1_000),
        federation=FederationConfig(),
    )
    raw = ex.execute(_single_plan(PageSpec(0, 4, 100)), make_ctx("ada"))
    assert raw.rows == [(1,), (value,)]


# --------------------------------------------------------------------------- shaping


def _shape(
    raw: RawResult, plan: Plan, ctx: CallContext, limits: LimitsConfig | None = None
) -> QueryResult:
    return shape_result(
        raw,
        plan,
        ctx,
        tool="query_sql",
        request={"sql": "SELECT x", "cursor": "old", "page_size": 4},
        codec=HmacCursorCodec(KEY, ttl_s=60),
        limits=limits or LimitsConfig(),
        config_version="v1",
    )


def test_page_bytes_shorten_the_page_with_a_cursor(make_ctx: Ctx) -> None:
    ctx = make_ctx("ana", tool="query_sql")
    plan = _single_plan(PageSpec(0, 100, 1000), ordered=False)
    rows: list[tuple[object, ...]] = [("y" * 3_000,) for _ in range(10)]
    raw = RawResult((RawColumn("x"),), rows, has_more=False, truncated=False)
    result = _shape(raw, plan, ctx, LimitsConfig(max_page_bytes=10_000))
    assert 0 < result.page.returned < 10 and result.page.has_more
    assert result.page.next_cursor and not result.annotations.truncated
    assert result.annotations.unordered_pagination
    payload = HmacCursorCodec(KEY, ttl_s=60).decode(
        result.page.next_cursor,
        tool="query_sql", subject="ana", role="analyst", config_version="v1",
    )  # fmt: skip
    assert payload.offset == result.page.returned
    assert "cursor" not in payload.request and "page_size" not in payload.request
    assert len(result.next_steps) <= 3


def test_oversized_value_and_non_finite_numbers(make_ctx: Ctx) -> None:
    ctx = make_ctx("ana")
    plan = _single_plan(PageSpec(0, 100, 1000))
    big = RawResult((RawColumn("x"),), [("z" * 2_000,)], has_more=False, truncated=False)
    with pytest.raises(WardedError) as exc:
        _shape(big, plan, ctx, LimitsConfig(max_value_bytes=1_000))
    assert exc.value.code is ErrorCode.RESULT_TOO_LARGE
    nan = RawResult((RawColumn("x"),), [(math.nan,)], has_more=False, truncated=False)
    result = _shape(nan, plan, ctx)
    assert result.rows == [[None]]
    assert any("NaN" in w for w in result.annotations.warnings)
    assert result.page.total_rows == 1
