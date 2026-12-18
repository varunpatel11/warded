"""Result and audit shapes serialize as documented."""

from __future__ import annotations

import json

from warded.audit.events import AuditEvent, AuditPrincipal
from warded.audit.sinks import MemorySink
from warded.errors import ErrorCode, ErrorFamily
from warded.results import Annotations, PageInfo, QueryResult, ResultColumn
from warded.types import AuthMethod, DataType, QueryMode, Surface


def test_query_result_round_trip() -> None:
    result = QueryResult(
        query_id="q1",
        columns=[ResultColumn(name="email", type=DataType.STRING, masked=True)],
        rows=[["***"]],
        page=PageInfo(offset=0, page_size=100, returned=1, has_more=False, total_rows=1),
        annotations=Annotations(masked_columns=["email"], sources=["shop"]),
    )
    assert QueryResult.model_validate_json(result.model_dump_json()) == result


def test_audit_event_never_carries_rows() -> None:
    assert "rows" not in AuditEvent.model_fields
    event = AuditEvent(
        event_id="e1",
        query_id="q1",
        surface=Surface.MCP,
        tool="query_sql",
        principal=AuditPrincipal(subject="ana", role="analyst", auth_method=AuthMethod.LOCAL),
        outcome="denied",
        error_code=ErrorCode.COLUMN_DENIED,
        error_family=ErrorFamily.COLUMN_DENIED,
        mode=QueryMode.SQL,
        relations=["shop.default.main.products"],
        columns=["unit_cost"],
    )
    line = json.loads(event.model_dump_json())
    assert line["v"] == 1 and line["outcome"] == "denied"
    sink = MemorySink()
    sink.emit(event)
    assert sink.events == [event]
