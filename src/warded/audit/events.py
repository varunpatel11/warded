"""The audit record. FROZEN CONTRACT.

One JSON line per tool call, success or failure, including discovery and explain
calls. Names are recorded *before* authorization so probing shows up. Never recorded:
result rows, credentials, tokens, cursor contents, or literals in SQL unless
``audit.redact_literals`` is false.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from warded.errors import ErrorCode, ErrorFamily, Stage
from warded.types import AuthMethod, QueryMode, Surface

__all__ = ["AUDIT_SCHEMA_VERSION", "AuditEvent", "AuditFragment", "AuditPrincipal"]

AUDIT_SCHEMA_VERSION = 1


def _now() -> datetime:
    return datetime.now(UTC)


class AuditPrincipal(BaseModel):
    model_config = ConfigDict(frozen=True)

    subject: str
    role: str | None
    auth_method: AuthMethod


class AuditFragment(BaseModel):
    model_config = ConfigDict(frozen=True)

    fragment_id: str
    source: str
    rows: int
    elapsed_ms: float
    cached: bool = False


class AuditEvent(BaseModel):
    """One call. Field order is the JSON key order."""

    model_config = ConfigDict(frozen=True)

    v: Literal[1] = 1
    ts: datetime = Field(default_factory=_now)
    event_id: str
    query_id: str
    surface: Surface
    tool: str
    principal: AuditPrincipal | None = Field(
        default=None, description="None only when authentication failed."
    )
    on_behalf_of: str | None = Field(
        default=None, description="Subject explained by explain_grants(principal=...)."
    )
    outcome: Literal["ok", "denied", "error"]
    error_code: ErrorCode | None = None
    error_family: ErrorFamily | None = None
    stage: Stage | None = None
    mode: QueryMode | None = None
    pinned_source: str | None = None
    sql_fingerprint: str | None = Field(
        default=None,
        description="'sha256:' over the parsed SQL with literals removed; 'sha256-tokens:'"
        " over the tokens of SQL refused before it was parsed; 'sha256-raw:' over SQL that"
        " could not be tokenized, was too long, or came from a caller whose credentials"
        " were refused; 'sha256-body:' over an HTTP request body that was never parsed.",
    )
    sql: str | None = Field(default=None, description="Caller SQL; literals redacted by default.")
    semantic: dict[str, JsonValue] | None = Field(
        default=None, description="Metrics, dimensions, filter fields and grain (no values)."
    )
    objects: list[str] = Field(default_factory=list, description="Objects the caller named.")
    relations: list[str] = Field(default_factory=list, description="Physical relations scanned.")
    columns: list[str] = Field(default_factory=list)
    unresolved: list[str] = Field(
        default_factory=list, description="Names that did not resolve (semantic-layer misses)."
    )
    row_rules: list[str] = Field(default_factory=list)
    masked_columns: list[str] = Field(default_factory=list)
    fragments: list[AuditFragment] = Field(default_factory=list)
    federated: bool = False
    rows_returned: int | None = None
    truncated: bool = False
    cached: bool = False
    duration_ms: float = 0.0
    config_version: str | None = None
