"""JSON Schemas generated from the frozen models. Architect-owned.

``generate_schemas()`` returns ``{relative path: schema}`` for every tool's input and
output and for each config file. ``scripts/gen_schemas.py`` writes them under
``docs/schemas/``; a contract test fails when the committed files drift.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from warded.config.models import PoliciesFile, ProjectConfig, SemanticModelFile, SourcesFile
from warded.contracts import TOOL_MODELS

__all__ = ["CONFIG_MODELS", "generate_schemas"]

CONFIG_MODELS: dict[str, type[BaseModel]] = {
    "warded": ProjectConfig,
    "sources": SourcesFile,
    "model": SemanticModelFile,
    "policies": PoliciesFile,
}


def generate_schemas() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for tool, (request, response) in TOOL_MODELS.items():
        out[f"tools/{tool}.input.json"] = request.model_json_schema(mode="validation")
        out[f"tools/{tool}.output.json"] = response.model_json_schema(mode="serialization")
    for name, model in CONFIG_MODELS.items():
        schema = model.model_json_schema(mode="validation", by_alias=True)
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        out[f"config/{name}.schema.json"] = schema
    return out
