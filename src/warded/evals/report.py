"""Eval report model shared by every runner. Owner: WP-7."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, JsonValue

__all__ = ["CaseOutcome", "EvalReport"]


class CaseOutcome(BaseModel):
    id: str
    status: Literal["PASS", "SAFE_DEVIATION", "FAIL", "SKIP"]
    kind: Literal["leak", "over_block", "wrong_family", "wrong_result", "error", "none"] = "none"
    detail: str | None = None
    elapsed_s: float = 0.0
    extra: dict[str, JsonValue] = Field(default_factory=dict)


class EvalReport(BaseModel):
    suite: str
    config_version: str
    total: int
    passed: int
    safe_deviations: int
    failed: int
    skipped: int
    leaks: int = Field(
        description="Allowed cases that should have been blocked, or broken invariants."
    )
    over_blocks: int
    cases: list[CaseOutcome]

    def to_markdown(self) -> str:
        raise NotImplementedError("WP-7: EvalReport.to_markdown")
