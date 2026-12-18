"""Tool contracts: names, order, validation rules and committed JSON Schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from warded.contracts import (
    TOOL_MODELS,
    ExplainQueryRequest,
    Filter,
    QuerySemanticRequest,
    QuerySqlRequest,
    SemanticQuerySpec,
)
from warded.schemas import generate_schemas

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "docs" / "schemas"


def test_tool_list_is_frozen_and_ordered() -> None:
    assert list(TOOL_MODELS) == [
        "whoami",
        "list_namespace",
        "describe_relation",
        "search_glossary",
        "query_semantic",
        "query_sql",
        "explain_query",
        "explain_grants",
        "audit_grants",
    ]


def test_every_request_accepts_role_and_forbids_extras() -> None:
    for tool, (request, _) in TOOL_MODELS.items():
        assert "role" in request.model_fields, tool
        assert request.model_config.get("extra") == "forbid", tool


def test_identity_is_never_an_argument() -> None:
    forbidden = {"subject", "user", "token", "principal_id", "as_user"}
    for tool, (request, _) in TOOL_MODELS.items():
        assert not (forbidden & set(request.model_fields)), tool


@pytest.mark.parametrize(
    ("value", "op", "ok"),
    [
        ("EMEA", "=", True),
        (["2025-01-01", "2025-12-31"], "between", True),
        (["2025-01-01"], "between", False),
        ([], "in", False),
        (["a", "b"], "in", True),
        (None, "is_null", True),
        ("x", "is_null", False),
        (["x"], "=", False),
    ],
)
def test_filter_value_shapes(value: Any, op: str, ok: bool) -> None:
    payload = {"field": "customers.region", "op": op, "value": value}
    if ok:
        Filter.model_validate(payload)
    else:
        with pytest.raises(ValidationError):
            Filter.model_validate(payload)


def test_query_requests_need_input_or_cursor() -> None:
    with pytest.raises(ValidationError):
        QuerySqlRequest.model_validate({})
    with pytest.raises(ValidationError):
        QuerySemanticRequest.model_validate({})
    assert QuerySqlRequest.model_validate({"cursor": "abc"}).sql is None
    assert QuerySemanticRequest.model_validate({"metrics": ["revenue"]}).metrics == ["revenue"]


def test_explain_query_needs_exactly_one_input() -> None:
    with pytest.raises(ValidationError):
        ExplainQueryRequest.model_validate({})
    with pytest.raises(ValidationError):
        ExplainQueryRequest.model_validate({"sql": "select 1", "semantic": {"metrics": ["x"]}})
    with pytest.raises(ValidationError):
        ExplainQueryRequest.model_validate({"semantic": {"metrics": ["x"]}, "source": "shop"})
    ExplainQueryRequest.model_validate({"semantic": SemanticQuerySpec(metrics=["x"]).model_dump()})


def test_unknown_arguments_rejected() -> None:
    with pytest.raises(ValidationError):
        QuerySqlRequest.model_validate({"sql": "select 1", "as_user": "admin"})


def test_committed_schemas_match_models() -> None:
    generated = generate_schemas()
    stale = []
    for rel, schema in generated.items():
        path = SCHEMA_DIR / rel
        on_disk = json.loads(path.read_text(encoding="utf-8")) if path.exists() else None
        if on_disk != json.loads(json.dumps(schema)):
            stale.append(rel)
    assert not stale, f"regenerate with: uv run python scripts/gen_schemas.py ({stale[:3]})"
