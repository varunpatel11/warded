"""Eval report model shared by every runner. Owner: WP-7."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, JsonValue

__all__ = ["CaseOutcome", "EvalReport", "build_report"]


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
        """A short human report: totals, then every failure, safe deviation and skip."""
        lines = [
            f"# Eval report: {self.suite}",
            "",
            f"Config version: `{self.config_version}`",
            "",
            "| Total | Passed | Safe deviations | Failed | Skipped | Leaks | Over-blocks |",
            "|---:|---:|---:|---:|---:|---:|---:|",
            f"| {self.total} | {self.passed} | {self.safe_deviations} | {self.failed}"
            f" | {self.skipped} | {self.leaks} | {self.over_blocks} |",
        ]
        sections: list[tuple[str, str]] = [
            ("FAIL", "Failures"),
            ("SAFE_DEVIATION", "Safe deviations"),
            ("SKIP", "Skipped"),
        ]
        for status, title in sections:
            rows = [c for c in self.cases if c.status == status]
            if not rows:
                continue
            lines += [
                "",
                f"## {title} ({len(rows)})",
                "",
                "| Case | Kind | Detail |",
                "|---|---|---|",
            ]
            lines += [f"| `{c.id}` | {c.kind} | {_cell(c.detail)} |" for c in rows]
        if self.failed == 0 and self.leaks == 0 and self.over_blocks == 0:
            lines += ["", "No failures."]
        return "\n".join(lines) + "\n"


def build_report(suite: str, config_version: str, cases: list[CaseOutcome]) -> EvalReport:
    """Count outcomes into an ``EvalReport``."""

    def count(status: str) -> int:
        return sum(1 for c in cases if c.status == status)

    return EvalReport(
        suite=suite,
        config_version=config_version,
        total=len(cases),
        passed=count("PASS"),
        safe_deviations=count("SAFE_DEVIATION"),
        failed=count("FAIL"),
        skipped=count("SKIP"),
        leaks=sum(1 for c in cases if c.status == "FAIL" and c.kind == "leak"),
        over_blocks=sum(1 for c in cases if c.status == "FAIL" and c.kind == "over_block"),
        cases=cases,
    )


def _cell(text: str | None) -> str:
    if not text:
        return ""
    flat = " ".join(text.split())
    if len(flat) > 300:
        flat = flat[:297] + "..."
    return flat.replace("|", "\\|")
