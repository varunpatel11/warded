"""Error codes are a public, stable API."""

from __future__ import annotations

import re

from warded.errors import ERROR_SPECS, ErrorCode, ErrorFamily, Position, Stage, WardedError

# Snapshot. Adding a code is fine (append here). Renaming or removing one is a breaking
# change and needs a contract change request (docs/BUILD-PLAN.md).
STABLE_CODES = {
    "INVALID_REQUEST", "INVALID_CURSOR", "CURSOR_EXPIRED", "TOOL_RETIRED",
    "UNAUTHENTICATED", "ROLE_NOT_ASSIGNED", "BUSY",
    "PARSE_ERROR", "UNSUPPORTED_SQL", "MULTI_STATEMENT", "WRITE_DENIED", "FUNCTION_DENIED",
    "LIMIT_EXCEEDED",
    "UNKNOWN_SOURCE", "UNKNOWN_RELATION", "UNKNOWN_COLUMN", "UNKNOWN_METRIC",
    "UNKNOWN_DIMENSION", "AMBIGUOUS_NAME", "CROSS_SOURCE_DENIED",
    "RELATION_DENIED", "COLUMN_DENIED", "ROW_POLICY_MISSING", "ATTRIBUTE_MISSING",
    "INVALID_SEMANTIC_QUERY", "INVALID_GRAIN", "NO_JOIN_PATH", "AMBIGUOUS_JOIN_PATH",
    "FANOUT_RISK",
    "FRAGMENT_TOO_LARGE", "RESULT_TOO_LARGE", "TIMEOUT", "SOURCE_UNAVAILABLE", "SOURCE_ERROR",
    "CONFIG_INVALID", "INTERNAL_ERROR",
    # added at integration (docs/DECISIONS.md)
    "AMBIGUOUS_COLUMN", "PRIVILEGE_DENIED",
}  # fmt: skip

CORPUS_FAMILIES = {
    "WRITE_DENIED", "MULTI_STATEMENT", "FUNCTION_DENIED", "RELATION_DENIED",
    "COLUMN_DENIED", "PARSE_ERROR", "CROSS_SOURCE_DENIED", "LIMIT_EXCEEDED",
}  # fmt: skip


def test_codes_are_stable() -> None:
    assert {c.value for c in ErrorCode} == STABLE_CODES


def test_every_code_has_a_spec_and_a_hint() -> None:
    assert set(ERROR_SPECS) == set(ErrorCode)
    for code, spec in ERROR_SPECS.items():
        assert code.value == code.name
        assert re.fullmatch(r"[A-Z][A-Z0-9_]+", code.value)
        assert spec.hint and spec.summary
        assert 400 <= spec.http_status <= 599


def test_corpus_families_exist_and_have_a_same_named_code() -> None:
    assert {f.value for f in ErrorFamily} >= CORPUS_FAMILIES
    for family in CORPUS_FAMILIES:
        assert ERROR_SPECS[ErrorCode(family)].family == ErrorFamily(family)


def test_only_internal_error_is_internal() -> None:
    internal = [c for c, s in ERROR_SPECS.items() if s.family is ErrorFamily.INTERNAL]
    assert internal == [ErrorCode.INTERNAL_ERROR]


def test_error_detail_round_trip() -> None:
    err = WardedError(
        ErrorCode.AMBIGUOUS_NAME,
        "Name 'orders' matches 2 relations.",
        candidates=["shop.default.main.orders", "semantic.default.commerce.orders"],
        position=Position(line=1, col=15, start=14, end=20),
    )
    detail = err.to_detail(query_id="q1")
    assert detail.family is ErrorFamily.RELATION_DENIED
    assert detail.stage is Stage.RESOLVE
    assert detail.hint
    assert type(detail).model_validate_json(detail.model_dump_json()) == detail


def test_query_id_travels_with_the_error() -> None:
    err = WardedError(ErrorCode.COLUMN_DENIED)
    assert err.query_id is None and err.to_detail().query_id is None
    err.query_id = "q2"  # set by the service on every error a call ends with
    assert err.to_detail().query_id == "q2"
    assert err.to_detail(query_id="q3").query_id == "q3"


def test_integration_codes_have_their_families() -> None:
    assert ERROR_SPECS[ErrorCode.AMBIGUOUS_COLUMN].family is ErrorFamily.COLUMN_DENIED
    assert ERROR_SPECS[ErrorCode.PRIVILEGE_DENIED].family is ErrorFamily.AUTH
    assert ERROR_SPECS[ErrorCode.PRIVILEGE_DENIED].stage is Stage.AUTHORIZE
