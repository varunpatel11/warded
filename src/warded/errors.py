"""Stable error codes, their families and the error wire format.

FROZEN CONTRACT. Codes are part of the public API: agents branch on them. Never rename
or reuse a code; add new ones and retire old ones with a replacement hint.

Each code belongs to one *family*. Families are coarse, stable buckets for clients and
evals. The eight guardrail families of the attack corpus (``evals/governance``) are
families here with the same names: WRITE_DENIED, MULTI_STATEMENT, FUNCTION_DENIED,
RELATION_DENIED, COLUMN_DENIED, PARSE_ERROR, CROSS_SOURCE_DENIED, LIMIT_EXCEEDED.
Where a family has one obvious cause, the code has the family's name too.

Caller errors travel as data: an MCP tool result with ``isError: true`` and the
``ErrorDetail`` as structured content, an HTTP 4xx body, or a CLI exit code. Only
``INTERNAL_ERROR`` uses the protocol's own error channel.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, JsonValue

__all__ = [
    "ERROR_SPECS",
    "ErrorCode",
    "ErrorDetail",
    "ErrorFamily",
    "ErrorSpec",
    "Position",
    "Stage",
    "WardedError",
]


class Stage(StrEnum):
    """Pipeline stage that refused the request (docs/DESIGN.md section 4)."""

    REQUEST = "request"
    AUTHENTICATE = "authenticate"
    ADMIT = "admit"
    GUARD = "guard"
    RESOLVE = "resolve"
    AUTHORIZE = "authorize"
    COMPILE = "compile"
    PLAN = "plan"
    EXECUTE = "execute"
    SHAPE = "shape"
    CONFIG = "config"
    INTERNAL = "internal"


class ErrorFamily(StrEnum):
    """Coarse error buckets. The first eight match the attack-corpus families."""

    WRITE_DENIED = "WRITE_DENIED"
    MULTI_STATEMENT = "MULTI_STATEMENT"
    FUNCTION_DENIED = "FUNCTION_DENIED"
    RELATION_DENIED = "RELATION_DENIED"
    COLUMN_DENIED = "COLUMN_DENIED"
    PARSE_ERROR = "PARSE_ERROR"
    CROSS_SOURCE_DENIED = "CROSS_SOURCE_DENIED"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    INVALID_REQUEST = "INVALID_REQUEST"
    AUTH = "AUTH"
    SEMANTIC = "SEMANTIC"
    UNAVAILABLE = "UNAVAILABLE"
    SOURCE_ERROR = "SOURCE_ERROR"
    CONFIG = "CONFIG"
    INTERNAL = "INTERNAL"


class ErrorCode(StrEnum):
    """Every error the layer can return. Values equal names."""

    # request
    INVALID_REQUEST = "INVALID_REQUEST"
    INVALID_CURSOR = "INVALID_CURSOR"
    CURSOR_EXPIRED = "CURSOR_EXPIRED"
    TOOL_RETIRED = "TOOL_RETIRED"
    # authenticate
    UNAUTHENTICATED = "UNAUTHENTICATED"
    ROLE_NOT_ASSIGNED = "ROLE_NOT_ASSIGNED"
    # admit
    BUSY = "BUSY"
    # guard
    PARSE_ERROR = "PARSE_ERROR"
    UNSUPPORTED_SQL = "UNSUPPORTED_SQL"
    MULTI_STATEMENT = "MULTI_STATEMENT"
    WRITE_DENIED = "WRITE_DENIED"
    FUNCTION_DENIED = "FUNCTION_DENIED"
    LIMIT_EXCEEDED = "LIMIT_EXCEEDED"
    # resolve
    UNKNOWN_SOURCE = "UNKNOWN_SOURCE"
    UNKNOWN_RELATION = "UNKNOWN_RELATION"
    UNKNOWN_COLUMN = "UNKNOWN_COLUMN"
    UNKNOWN_METRIC = "UNKNOWN_METRIC"
    UNKNOWN_DIMENSION = "UNKNOWN_DIMENSION"
    AMBIGUOUS_NAME = "AMBIGUOUS_NAME"
    AMBIGUOUS_COLUMN = "AMBIGUOUS_COLUMN"
    CROSS_SOURCE_DENIED = "CROSS_SOURCE_DENIED"
    # authorize
    RELATION_DENIED = "RELATION_DENIED"
    COLUMN_DENIED = "COLUMN_DENIED"
    ROW_POLICY_MISSING = "ROW_POLICY_MISSING"
    ATTRIBUTE_MISSING = "ATTRIBUTE_MISSING"
    PRIVILEGE_DENIED = "PRIVILEGE_DENIED"
    # compile (semantic)
    INVALID_SEMANTIC_QUERY = "INVALID_SEMANTIC_QUERY"
    INVALID_GRAIN = "INVALID_GRAIN"
    NO_JOIN_PATH = "NO_JOIN_PATH"
    AMBIGUOUS_JOIN_PATH = "AMBIGUOUS_JOIN_PATH"
    FANOUT_RISK = "FANOUT_RISK"
    # plan / execute
    FRAGMENT_TOO_LARGE = "FRAGMENT_TOO_LARGE"
    RESULT_TOO_LARGE = "RESULT_TOO_LARGE"
    TIMEOUT = "TIMEOUT"
    SOURCE_UNAVAILABLE = "SOURCE_UNAVAILABLE"
    SOURCE_ERROR = "SOURCE_ERROR"
    # config / internal
    CONFIG_INVALID = "CONFIG_INVALID"
    INTERNAL_ERROR = "INTERNAL_ERROR"


@dataclass(frozen=True, slots=True)
class ErrorSpec:
    """Static facts about a code: family, stage, HTTP status, retry and the default hint."""

    family: ErrorFamily
    stage: Stage
    http_status: int
    retryable: bool
    summary: str
    hint: str


F = ErrorFamily
S = Stage
C = ErrorCode

ERROR_SPECS: Final[Mapping[ErrorCode, ErrorSpec]] = MappingProxyType(
    {
        C.INVALID_REQUEST: ErrorSpec(
            F.INVALID_REQUEST,
            S.REQUEST,
            400,
            False,
            "The arguments failed validation.",
            "Fix the named argument; the tool's input schema lists every field.",
        ),
        C.INVALID_CURSOR: ErrorSpec(
            F.INVALID_REQUEST,
            S.REQUEST,
            400,
            False,
            "The cursor is malformed, was altered, or was issued to another caller or role.",
            "Pass next_cursor back unchanged, from the same caller and role, or re-run the query.",
        ),
        C.CURSOR_EXPIRED: ErrorSpec(
            F.INVALID_REQUEST,
            S.REQUEST,
            410,
            False,
            "The cursor is too old or the configuration changed since it was issued.",
            "Re-run the query without a cursor to get fresh pages.",
        ),
        C.TOOL_RETIRED: ErrorSpec(
            F.INVALID_REQUEST,
            S.REQUEST,
            410,
            False,
            "This tool was retired.",
            "Call the replacement tool named in details.replacement.",
        ),
        C.UNAUTHENTICATED: ErrorSpec(
            F.AUTH,
            S.AUTHENTICATE,
            401,
            False,
            "No valid credentials were presented.",
            "Send a bearer token the server knows, or configure a local identity for CLI use.",
        ),
        C.ROLE_NOT_ASSIGNED: ErrorSpec(
            F.AUTH,
            S.AUTHENTICATE,
            403,
            False,
            "The requested role is not assigned to the caller.",
            "Call whoami to see your roles, then pass one of them as 'role' or omit it.",
        ),
        C.BUSY: ErrorSpec(
            F.UNAVAILABLE,
            S.ADMIT,
            429,
            True,
            "The concurrency budget for this caller or server is full.",
            "Retry after retry_after_s seconds.",
        ),
        C.PARSE_ERROR: ErrorSpec(
            F.PARSE_ERROR,
            S.GUARD,
            400,
            False,
            "The SQL could not be parsed unambiguously in the expected dialect.",
            "Check the SQL at the reported position. Quote identifiers that are SQL keywords.",
        ),
        C.UNSUPPORTED_SQL: ErrorSpec(
            F.PARSE_ERROR,
            S.GUARD,
            400,
            False,
            "The SQL parses but uses a construct this layer does not support here.",
            "Rewrite without the named construct; details.construct names it.",
        ),
        C.MULTI_STATEMENT: ErrorSpec(
            F.MULTI_STATEMENT,
            S.GUARD,
            400,
            False,
            "The input holds more than one statement.",
            "Send exactly one SELECT statement per call.",
        ),
        C.WRITE_DENIED: ErrorSpec(
            F.WRITE_DENIED,
            S.GUARD,
            403,
            False,
            "Only read-only queries are allowed; this statement writes, changes state or is"
            " not a query.",
            "Send a single SELECT (WITH ... SELECT is fine). Writes, DDL, PRAGMA, SET, ATTACH,"
            " COPY and SELECT INTO are never allowed.",
        ),
        C.FUNCTION_DENIED: ErrorSpec(
            F.FUNCTION_DENIED,
            S.GUARD,
            403,
            False,
            "The query calls a function or table function that is not on the allow-list.",
            "Remove the function named in details.function; file, network and system functions"
            " are never allowed.",
        ),
        C.LIMIT_EXCEEDED: ErrorSpec(
            F.LIMIT_EXCEEDED,
            S.GUARD,
            400,
            False,
            "A LIMIT or OFFSET is not a non-negative integer literal, or is above max_rows.",
            "Use a literal LIMIT no larger than details.max_rows, or page with next_cursor.",
        ),
        C.UNKNOWN_SOURCE: ErrorSpec(
            F.RELATION_DENIED,
            S.RESOLVE,
            404,
            False,
            "No source with that name is visible to you.",
            "Call list_namespace with path '' to see the sources you can use.",
        ),
        C.UNKNOWN_RELATION: ErrorSpec(
            F.RELATION_DENIED,
            S.RESOLVE,
            404,
            False,
            "No table, view, model or metric with that name is visible to you.",
            "Check candidates, or call list_namespace or search_glossary to find the name.",
        ),
        C.UNKNOWN_COLUMN: ErrorSpec(
            F.COLUMN_DENIED,
            S.RESOLVE,
            404,
            False,
            "No column with that name is visible on the relation.",
            "Call describe_relation to list the columns you can use.",
        ),
        C.UNKNOWN_METRIC: ErrorSpec(
            F.RELATION_DENIED,
            S.RESOLVE,
            404,
            False,
            "No metric with that name is visible to you.",
            "Call list_namespace with kind 'metric' or search_glossary to find metrics.",
        ),
        C.UNKNOWN_DIMENSION: ErrorSpec(
            F.COLUMN_DENIED,
            S.RESOLVE,
            404,
            False,
            "No dimension with that name is reachable from the requested metrics.",
            "Call describe_relation on the metric to list its dimensions.",
        ),
        C.AMBIGUOUS_NAME: ErrorSpec(
            F.RELATION_DENIED,
            S.RESOLVE,
            409,
            False,
            "The name matches more than one object.",
            "Qualify the name with one of the candidates.",
        ),
        C.AMBIGUOUS_COLUMN: ErrorSpec(
            F.COLUMN_DENIED,
            S.RESOLVE,
            409,
            False,
            "The column name matches a column of more than one relation in scope.",
            "Qualify the column with one of the candidates (alias.column).",
        ),
        C.CROSS_SOURCE_DENIED: ErrorSpec(
            F.CROSS_SOURCE_DENIED,
            S.RESOLVE,
            403,
            False,
            "The query reaches a source this call or role may not combine.",
            "Query that source on its own, drop 'source' for a cross-source query you are"
            " allowed to run, or use a semantic metric.",
        ),
        C.RELATION_DENIED: ErrorSpec(
            F.RELATION_DENIED,
            S.AUTHORIZE,
            403,
            False,
            "You can see this object but your role may not query it.",
            "Call explain_grants on the object to see which grant is missing.",
        ),
        C.COLUMN_DENIED: ErrorSpec(
            F.COLUMN_DENIED,
            S.AUTHORIZE,
            403,
            False,
            "A referenced column or field is not granted to your role.",
            "Remove the column named in details.column, or call explain_grants on the relation.",
        ),
        C.ROW_POLICY_MISSING: ErrorSpec(
            F.RELATION_DENIED,
            S.AUTHORIZE,
            403,
            False,
            "The relation requires a row rule and your role has none, so access is denied.",
            "Ask an administrator to add a row rule for your role; explain_grants shows the gap.",
        ),
        C.ATTRIBUTE_MISSING: ErrorSpec(
            F.RELATION_DENIED,
            S.AUTHORIZE,
            403,
            False,
            "A row rule needs an identity attribute you do not have, so access is denied.",
            "Ask an administrator to set the attribute named in details.attribute for you.",
        ),
        C.PRIVILEGE_DENIED: ErrorSpec(
            F.AUTH,
            S.AUTHORIZE,
            403,
            False,
            "Your role lacks the privilege this call needs (explain_any or audit).",
            "Call whoami to see your roles; details.privilege names the missing privilege.",
        ),
        C.INVALID_SEMANTIC_QUERY: ErrorSpec(
            F.SEMANTIC,
            S.COMPILE,
            422,
            False,
            "The semantic query is not valid for these metrics and dimensions.",
            "Fix the part named in details; describe_relation on a metric lists valid inputs.",
        ),
        C.INVALID_GRAIN: ErrorSpec(
            F.SEMANTIC,
            S.COMPILE,
            422,
            False,
            "The time grain does not apply to the requested dimensions.",
            "Add a time dimension, or use a grain listed in its time_grains.",
        ),
        C.NO_JOIN_PATH: ErrorSpec(
            F.SEMANTIC,
            S.COMPILE,
            422,
            False,
            "A dimension or filter cannot be reached from a metric's dataset.",
            "Use dimensions listed by describe_relation for every requested metric.",
        ),
        C.AMBIGUOUS_JOIN_PATH: ErrorSpec(
            F.SEMANTIC,
            S.COMPILE,
            422,
            False,
            "More than one join path reaches the dimension.",
            "Ask the model owner to name the intended relationship; candidates lists the paths.",
        ),
        C.FANOUT_RISK: ErrorSpec(
            F.SEMANTIC,
            S.COMPILE,
            422,
            False,
            "Reaching the dimension needs a one-to-many join, which would double count.",
            "Pick a dimension on the metric's own dataset or on a many-to-one path.",
        ),
        C.FRAGMENT_TOO_LARGE: ErrorSpec(
            F.LIMIT_EXCEEDED,
            S.EXECUTE,
            413,
            False,
            "A cross-source fragment returned more rows than fragment_max_rows.",
            "Filter the named fragment's relation, or aggregate it in a per-source CTE first.",
        ),
        C.RESULT_TOO_LARGE: ErrorSpec(
            F.LIMIT_EXCEEDED,
            S.EXECUTE,
            413,
            False,
            "A row, value or hub-side working set exceeded a byte or memory limit.",
            "Select fewer or narrower columns, or aggregate.",
        ),
        C.TIMEOUT: ErrorSpec(
            F.LIMIT_EXCEEDED,
            S.EXECUTE,
            504,
            False,
            "The query ran past its time limit and was cancelled.",
            "Add filters, aggregate earlier, or avoid cross joins.",
        ),
        C.SOURCE_UNAVAILABLE: ErrorSpec(
            F.UNAVAILABLE,
            S.EXECUTE,
            503,
            True,
            "The source could not be reached.",
            "Retry after retry_after_s seconds.",
        ),
        C.SOURCE_ERROR: ErrorSpec(
            F.SOURCE_ERROR,
            S.EXECUTE,
            502,
            False,
            "The backend rejected the generated statement.",
            "Check the message; explain_query shows the SQL that was sent.",
        ),
        C.CONFIG_INVALID: ErrorSpec(
            F.CONFIG,
            S.CONFIG,
            500,
            False,
            "The configuration is invalid.",
            "Run 'warded check' and fix the reported files.",
        ),
        C.INTERNAL_ERROR: ErrorSpec(
            F.INTERNAL,
            S.INTERNAL,
            500,
            False,
            "Unexpected server fault. Nothing was returned.",
            "Report it with the query_id.",
        ),
    }
)

del F, S, C


class Position(BaseModel):
    """Location of the offending text in the submitted SQL (1-based line and column)."""

    model_config = ConfigDict(frozen=True)

    line: int = Field(ge=1)
    col: int = Field(ge=1)
    start: int | None = Field(default=None, ge=0, description="0-based character offset")
    end: int | None = Field(default=None, ge=0, description="0-based exclusive end offset")


class ErrorDetail(BaseModel):
    """Error wire format, identical on every surface."""

    model_config = ConfigDict(frozen=True)

    code: ErrorCode
    family: ErrorFamily
    stage: Stage
    message: str
    hint: str | None = None
    candidates: list[str] = Field(
        default_factory=list,
        description="Names you can see that may be what you meant. Never includes hidden objects.",
    )
    position: Position | None = None
    retryable: bool = False
    retry_after_s: float | None = None
    query_id: str | None = None
    details: dict[str, JsonValue] = Field(default_factory=dict)


class WardedError(Exception):
    """The only exception type components raise for caller-visible failures.

    Anything else escaping a component is an internal fault: the service turns it into
    ``INTERNAL_ERROR`` and logs it, and never shows its text to the caller.

    ``query_id`` is set by the service (``Warded``) on every error a call ends with, so
    ``to_detail()`` carries it to every surface. Components leave it unset.
    """

    def __init__(
        self,
        code: ErrorCode,
        message: str | None = None,
        *,
        hint: str | None = None,
        candidates: Sequence[str] = (),
        position: Position | None = None,
        retry_after_s: float | None = None,
        details: Mapping[str, JsonValue] | None = None,
        query_id: str | None = None,
    ) -> None:
        self.code = code
        self.spec = ERROR_SPECS[code]
        self.message = message or self.spec.summary
        self.hint = hint if hint is not None else self.spec.hint
        self.candidates = list(candidates)
        self.position = position
        self.retry_after_s = retry_after_s
        self.details: dict[str, JsonValue] = dict(details or {})
        self.query_id = query_id
        super().__init__(f"{code}: {self.message}")

    @property
    def family(self) -> ErrorFamily:
        return self.spec.family

    @property
    def stage(self) -> Stage:
        return self.spec.stage

    @property
    def http_status(self) -> int:
        return self.spec.http_status

    def to_detail(self, query_id: str | None = None) -> ErrorDetail:
        """The wire form. ``query_id`` defaults to the one the service attached."""
        return ErrorDetail(
            code=self.code,
            family=self.family,
            stage=self.stage,
            message=self.message,
            hint=self.hint,
            candidates=self.candidates,
            position=self.position,
            retryable=self.spec.retryable,
            retry_after_s=self.retry_after_s,
            query_id=query_id if query_id is not None else self.query_id,
            details=self.details,
        )
