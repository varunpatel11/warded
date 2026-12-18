"""Load and validate a project: warded.yaml plus the files it names.

Architect-owned (frozen behaviour). Hot reload is future work; ``LoadedConfig`` is
immutable so a reloader can swap it atomically later.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, JsonValue, ValidationError

from warded.config.models import PoliciesFile, ProjectConfig, SemanticModelFile, SourcesFile
from warded.errors import ErrorCode, WardedError

__all__ = [
    "PROJECT_FILENAME",
    "LoadedConfig",
    "LoadedModel",
    "load_project",
    "load_yaml_model",
    "resolve_project_path",
]

PROJECT_FILENAME = "warded.yaml"


@dataclass(frozen=True, slots=True)
class LoadedModel:
    path: Path
    model: SemanticModelFile


@dataclass(frozen=True, slots=True)
class LoadedConfig:
    """A validated project. ``version`` hashes every file's validated content."""

    project_dir: Path
    project_path: Path
    project: ProjectConfig
    sources: SourcesFile
    models: tuple[LoadedModel, ...]
    policies: PoliciesFile
    version: str

    def resolve(self, relative: str) -> Path:
        """Resolve a path from a config file against the project directory."""
        return resolve_project_path(self.project_dir, relative)


def resolve_project_path(project_dir: Path, relative: str) -> Path:
    path = Path(relative).expanduser()
    return path if path.is_absolute() else (project_dir / path)


def _config_error(problems: list[tuple[str, str, str]]) -> WardedError:
    """Build CONFIG_INVALID from (file, location, message) triples."""
    file, loc, msg = problems[0]
    more = f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""
    items: list[JsonValue] = [{"file": f, "loc": lo, "msg": m} for f, lo, m in problems]
    return WardedError(
        ErrorCode.CONFIG_INVALID, f"{file}: {loc}: {msg}{more}", details={"errors": items}
    )


def _read_yaml(path: Path) -> Any:
    try:
        with path.open(encoding="utf-8") as fh:
            return yaml.safe_load(fh)
    except FileNotFoundError:
        raise _config_error([(str(path), "", "file not found")]) from None
    except yaml.YAMLError as exc:
        raise _config_error([(str(path), "", f"invalid YAML: {exc}")]) from None


def load_yaml_model[M: BaseModel](path: Path, model: type[M]) -> M:
    """Read one YAML file into a config model, or raise CONFIG_INVALID listing every error."""
    data = _read_yaml(path)
    if not isinstance(data, dict):
        raise _config_error([(str(path), "", "expected a mapping at top level")])
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise _config_error(
            [(str(path), ".".join(str(p) for p in e["loc"]), e["msg"]) for e in exc.errors()]
        ) from None


def _digest(*models: BaseModel) -> str:
    h = hashlib.sha256()
    for m in models:
        h.update(json.dumps(m.model_dump(mode="json"), sort_keys=True).encode())
        h.update(b"\x00")
    return "sha256:" + h.hexdigest()[:32]


def load_project(path: str | Path) -> LoadedConfig:
    """Load a project from a ``warded.yaml`` file or a directory that contains one.

    Raises ``WardedError(CONFIG_INVALID)`` with ``details.errors`` listing problems.
    Cross-file semantics (addresses that exist, grants that point somewhere) are checked
    later by the catalog and by ``PolicyEngine.lint``; this function checks shape only,
    plus uniqueness of model names within a domain.
    """
    p = Path(path).expanduser().resolve()
    project_path = p / PROJECT_FILENAME if p.is_dir() else p
    project = load_yaml_model(project_path, ProjectConfig)
    project_dir = project_path.parent

    sources = load_yaml_model(resolve_project_path(project_dir, project.sources), SourcesFile)
    policies = load_yaml_model(resolve_project_path(project_dir, project.policies), PoliciesFile)

    model_paths: list[Path] = []
    for pattern in project.models:
        for match in sorted(project_dir.glob(pattern)):
            if match.is_file() and match not in model_paths:
                model_paths.append(match)
    models = tuple(LoadedModel(mp, load_yaml_model(mp, SemanticModelFile)) for mp in model_paths)

    seen: dict[tuple[str, str], Path] = {}
    for lm in models:
        key = (lm.model.domain, lm.model.name)
        if key in seen:
            msg = f"model {key[0]}.{key[1]} is also defined in {seen[key]}"
            raise _config_error([(str(lm.path), "name", msg)])
        seen[key] = lm.path

    version = _digest(project, sources, policies, *(lm.model for lm in models))
    return LoadedConfig(
        project_dir=project_dir,
        project_path=project_path,
        project=project,
        sources=sources,
        models=models,
        policies=policies,
        version=version,
    )
