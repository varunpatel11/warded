"""The query result shape returned by ``query_semantic`` and ``query_sql``.

FROZEN CONTRACT.

Annotations make partial or filtered answers visible, so an empty or short result is
never mistaken for a business fact. Truncation is never silent: when ``max_rows``
stops a result, ``annotations.truncated`` is true and ``page.next_cursor`` is null.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from warded.types import DataType

__all__ = ["Annotations", "NextStep", "PageInfo", "QueryResult", "ResultColumn"]


class ResultColumn(BaseModel):
    """One output column."""

    model_config = ConfigDict(frozen=True)

    name: str
    type: DataType
    masked: bool = Field(
        default=False,
        description="True when any input this column derives from was masked for your role.",
    )
    description: str | None = None


class PageInfo(BaseModel):
    """Where this page sits in the full result."""

    model_config = ConfigDict(frozen=True)

    offset: int = Field(ge=0)
    page_size: int = Field(ge=1)
    returned: int = Field(ge=0)
    has_more: bool = Field(description="More rows are available within max_rows.")
    next_cursor: str | None = Field(
        default=None, description="Pass back as 'cursor' to get the next page. Null at the end."
    )
    total_rows: int | None = Field(
        default=None, description="Known only when the last page has been reached."
    )


class Annotations(BaseModel):
    """Facts about how the answer was produced. Absent facts are false or empty."""

    model_config = ConfigDict(frozen=True)

    truncated: bool = Field(
        default=False, description="The result hit max_rows; rows beyond it were not returned."
    )
    truncated_reason: Literal["max_rows"] | None = Field(
        default=None,
        description="Why rows were dropped. A page shortened to fit max_page_bytes is not"
        " truncated: it keeps has_more and a cursor, and a warning says so.",
    )
    max_rows: int | None = None
    filtered: bool = Field(default=False, description="A row rule restricted the rows you can see.")
    row_rules_applied: list[str] = Field(
        default_factory=list, description="Names of the row rules that filtered this result."
    )
    masked_columns: list[str] = Field(
        default_factory=list, description="Output columns derived from masked inputs."
    )
    cached: bool = False
    cache_age_s: float | None = None
    federated: bool = Field(default=False, description="Rows were joined across sources.")
    sources: list[str] = Field(default_factory=list)
    unordered_pagination: bool = Field(
        default=False,
        description="The query has no ORDER BY, so pages may overlap or skip rows.",
    )
    warnings: list[str] = Field(default_factory=list)


class NextStep(BaseModel):
    """A server-generated suggestion for the next call. Never suggests a call your role
    would be refused."""

    model_config = ConfigDict(frozen=True)

    tool: str
    arguments: dict[str, JsonValue]
    why: str


class QueryResult(BaseModel):
    """Rows plus everything needed to interpret them."""

    model_config = ConfigDict(frozen=True)

    query_id: str
    columns: list[ResultColumn]
    rows: list[list[JsonValue]] = Field(
        description="Row-major values. Dates and timestamps are ISO-8601 strings; decimals are"
        " numbers; binary is 'base64:<data>'."
    )
    page: PageInfo
    annotations: Annotations = Field(default_factory=Annotations)
    next_steps: list[NextStep] = Field(default_factory=list)
