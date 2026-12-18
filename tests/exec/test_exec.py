"""WP-5 acceptance: cursors, value shaping, the federation engine and the cache."""

from __future__ import annotations

import datetime as dt
import time
from decimal import Decimal

import pytest

from warded.config.models import FederationConfig
from warded.cursor import HmacCursorCodec
from warded.errors import ErrorCode, WardedError
from warded.exec.cache import TtlCache
from warded.exec.federation import FederationEngine
from warded.exec.shaping import to_json_value
from warded.ir import CursorPayload, FetchResult, RawColumn
from warded.types import DataType

pytestmark = pytest.mark.pending("WP-5")


def _payload(**kw: object) -> CursorPayload:
    base: dict[str, object] = {
        "tool": "query_sql", "request": {"sql": "SELECT 1"}, "offset": 100, "page_size": 100,
        "subject": "ana", "role": "analyst", "config_version": "v1", "issued_at": time.time(),
    }  # fmt: skip
    base.update(kw)
    return CursorPayload(**base)  # type: ignore[arg-type]


def test_cursor_round_trip_and_binding() -> None:
    codec = HmacCursorCodec(b"k" * 32, ttl_s=60)
    token = codec.encode(_payload())
    ok = codec.decode(token, tool="query_sql", subject="ana", role="analyst", config_version="v1")
    assert ok.offset == 100
    for kwargs, code in [
        ({"subject": "mo"}, ErrorCode.INVALID_CURSOR),
        ({"role": "admin"}, ErrorCode.INVALID_CURSOR),
        ({"config_version": "v2"}, ErrorCode.CURSOR_EXPIRED),
    ]:
        args = {
            "tool": "query_sql",
            "subject": "ana",
            "role": "analyst",
            "config_version": "v1",
        } | kwargs
        with pytest.raises(WardedError) as exc:
            codec.decode(token, **args)
        assert exc.value.code is code
    with pytest.raises(WardedError) as exc:
        codec.decode(
            token[:-2] + "xx", tool="query_sql", subject="ana", role="analyst", config_version="v1"
        )
    assert exc.value.code is ErrorCode.INVALID_CURSOR


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (Decimal("12.50"), 12.5),
        (dt.date(2026, 5, 1), "2026-05-01"),
        (dt.datetime(2026, 5, 1, 13, 0), "2026-05-01T13:00:00"),
        (b"\x00\x01", "base64:AAE="),
        (None, None),
    ],
)
def test_json_values(value: object, expected: object) -> None:
    assert to_json_value(value) == expected


def test_federation_engine_joins_loaded_fragments() -> None:
    engine = FederationEngine(FederationConfig())
    engine.load("f1", [(RawColumn("id"), DataType.INTEGER)], [(1,), (2,)])
    engine.load("f2", [(RawColumn("order_id"), DataType.INTEGER)], [(2,), (3,)])
    result = engine.run(
        "SELECT f1.id FROM f1 JOIN f2 ON f1.id = f2.order_id", max_rows=10, timeout_s=5
    )
    assert result.rows == [(2,)]
    with pytest.raises(WardedError):
        engine.run("SELECT * FROM read_csv('/etc/passwd')", max_rows=10, timeout_s=5)
    engine.close()


def test_cache_expires() -> None:
    cache = TtlCache(ttl_s=0.05, max_entry_bytes=10_000)
    value = FetchResult(columns=(RawColumn("x"),), rows=[(1,)], overflow=False)
    cache.put("k", value)
    hit = cache.get("k")
    assert hit is not None and hit[0] == value
    time.sleep(0.1)
    assert cache.get("k") is None
