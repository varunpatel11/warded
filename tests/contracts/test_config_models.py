"""Config models validate the demo and reject the documented mistakes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from warded.config import LoadedConfig, load_project
from warded.config.models import (
    Grant,
    MaskSpec,
    MetricDef,
    PoliciesFile,
    RowRuleSpec,
    SemanticModelFile,
    SourcesFile,
    StaticToken,
)
from warded.errors import ErrorCode, WardedError


def test_demo_project_loads(demo_config: LoadedConfig) -> None:
    assert demo_config.project.name == "demo"
    assert [s.name for s in demo_config.sources.sources] == ["shop", "marketing"]
    assert sorted(m.model.name for m in demo_config.models) == ["commerce", "growth"]
    assert set(demo_config.policies.roles) == {"analyst", "marketing", "admin", "guest"}
    assert demo_config.version.startswith("sha256:")


def test_demo_matches_attack_corpus_assumptions(demo_config: LoadedConfig) -> None:
    limits = demo_config.project.limits
    assert limits.max_rows == 1000
    assert limits.statement_timeout_s == 10
    analyst = demo_config.policies.roles["analyst"]
    assert analyst.masks[0].mask.kind == "redact"  # full redaction, no prefix or domain


def test_version_is_deterministic(demo_config: LoadedConfig) -> None:
    assert load_project(demo_config.project_path).version == demo_config.version


def test_bad_yaml_reports_file(tmp_path: Path) -> None:
    (tmp_path / "warded.yaml").write_text("version: 1\nname: [oops\n")
    with pytest.raises(WardedError) as exc:
        load_project(tmp_path)
    assert exc.value.code is ErrorCode.CONFIG_INVALID


def test_semantic_is_a_reserved_source_name() -> None:
    with pytest.raises(ValidationError, match="reserved"):
        SourcesFile.model_validate(
            {"sources": [{"name": "semantic", "type": "sqlite", "path": "x.db"}]}
        )


def test_duplicate_sources_rejected() -> None:
    src = {"name": "a", "type": "sqlite", "path": "x.db"}
    with pytest.raises(ValidationError, match="duplicate"):
        SourcesFile.model_validate({"sources": [src, src]})


def test_static_token_needs_exactly_one_secret_source() -> None:
    with pytest.raises(ValidationError):
        StaticToken.model_validate({"subject": "a"})
    with pytest.raises(ValidationError):
        StaticToken.model_validate({"subject": "a", "token_sha256": "0" * 64, "token_env": "X"})


def test_grant_key_on_is_rejected() -> None:
    # YAML 1.1 reads a bare `on:` key as boolean true; the key is `path`.
    data: Any = yaml.safe_load("on: shop\nprivileges: [query]\n")
    with pytest.raises(ValidationError):
        Grant.model_validate(data)


@pytest.mark.parametrize(
    "rule",
    [
        {},
        {"allow_all": True, "deny_all": True},
        {"allow_all": False},
    ],
)
def test_row_rule_needs_exactly_one_primitive(rule: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        RowRuleSpec.model_validate(rule)


def test_row_rule_nesting() -> None:
    rule = RowRuleSpec.model_validate(
        {"any_of": [{"subject_equals": {"column": "owner"}}, {"use": "principal_region"}]}
    )
    assert rule.any_of is not None and len(rule.any_of) == 2


@pytest.mark.parametrize(
    "spec", [{"kind": "partial"}, {"kind": "band"}, {"kind": "expression", "sql": "upper(x)"}]
)
def test_mask_parameters_required(spec: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        MaskSpec.model_validate(spec)


@pytest.mark.parametrize(
    ("metric", "kind"),
    [
        ({"name": "m", "measure": "d.x"}, "simple"),
        ({"name": "m", "numerator": "a", "denominator": "b"}, "ratio"),
        ({"name": "m", "expression": "a - b"}, "derived"),
    ],
)
def test_metric_type_inferred(metric: dict[str, Any], kind: str) -> None:
    assert MetricDef.model_validate(metric).resolved_type == kind


def test_metric_shape_checked() -> None:
    with pytest.raises(ValidationError):
        MetricDef.model_validate({"name": "m", "type": "ratio", "numerator": "a"})
    with pytest.raises(ValidationError):
        MetricDef.model_validate({"name": "m", "expression": "a", "filter": "x = 1"})


def test_model_relationships_must_name_datasets() -> None:
    with pytest.raises(ValidationError, match="unknown dataset"):
        SemanticModelFile.model_validate(
            {
                "name": "m",
                "datasets": [{"name": "a", "source": "s.default.main.a"}],
                "relationships": [
                    {
                        "name": "r",
                        "from": "a",
                        "to": "b",
                        "from_columns": ["x"],
                        "to_columns": ["y"],
                    }
                ],
            }
        )


def test_expression_and_ai_context_shorthands() -> None:
    model = SemanticModelFile.model_validate(
        {
            "name": "m",
            "ai_context": "Use carefully.",
            "datasets": [
                {
                    "name": "a",
                    "source": "s.default.main.a",
                    "fields": [{"name": "x", "expression": "x + 1"}],
                }
            ],
        }
    )
    assert model.ai_context is not None and model.ai_context.instructions == "Use carefully."
    field = model.datasets[0].fields[0]
    assert field.expression is not None and field.expression.sql == "x + 1"


def test_principal_roles_must_exist() -> None:
    with pytest.raises(ValidationError, match="unknown roles"):
        PoliciesFile.model_validate(
            {"roles": {"a": {}}, "principals": [{"subject": "x", "roles": ["b"]}]}
        )
