"""Helpers shared by the eval runners. Owner: WP-7.

- Map a neutral case role (``analyst``) to the demo principal that acts in it (``ana``).
- Fetch every page of a ``QueryResult`` by following ``next_cursor``.
- Normalise values from warded (JSON) and from raw drivers (Python objects) to one
  comparable form, so the oracle and the guardrail can be compared cell by cell.
"""

from __future__ import annotations

import base64
import datetime as dt
import decimal
import math
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from pydantic import JsonValue

from warded.config.loader import LoadedConfig
from warded.config.models import PrincipalBinding
from warded.context import Credentials
from warded.results import QueryResult, ResultColumn
from warded.types import Surface

__all__ = [
    "Comparable",
    "FetchedResult",
    "collect_pages",
    "local_credentials",
    "normalize_row",
    "normalize_value",
    "principal_for_role",
]

Comparable = Any
"""A hashable, normalised cell value (None, bool, int, float, str or a tuple of them)."""

_TIMESTAMP_WITH_SPACE = re.compile(r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}(:\d{2}(\.\d+)?)?)")
_MAX_EXACT_FLOAT = 2.0**53
_MAX_PAGES = 100_000


def principal_for_role(
    config: LoadedConfig, role: str, overrides: Mapping[str, str] | None = None
) -> PrincipalBinding:
    """The principal binding that acts in ``role``.

    ``overrides`` maps role -> subject (for example the ``principals`` block of
    ``semantic_cases.yaml``). Otherwise the first principal whose default role is
    ``role`` wins, then the first principal that holds ``role`` at all.
    """
    bindings = config.policies.principals
    if overrides and role in overrides:
        subject = overrides[role]
        for binding in bindings:
            if binding.subject == subject:
                if role not in binding.roles:
                    raise ValueError(f"principal {subject!r} does not hold role {role!r}")
                return binding
        raise ValueError(f"principal {subject!r} for role {role!r} is not in policies.yaml")
    for binding in bindings:
        if binding.roles and binding.roles[0] == role:
            return binding
    for binding in bindings:
        if role in binding.roles:
            return binding
    raise ValueError(f"no principal in policies.yaml holds role {role!r}")


def local_credentials(subject: str) -> Credentials:
    """In-process credentials for a demo subject (needs ``identity.allow_local``)."""
    return Credentials(surface=Surface.PYTHON, local_subject=subject)


@dataclass
class FetchedResult:
    """Every page of one query, concatenated."""

    columns: list[ResultColumn]
    rows: list[list[JsonValue]]
    pages: list[QueryResult] = field(default_factory=list)

    @property
    def truncated(self) -> bool:
        return any(p.annotations.truncated for p in self.pages)

    @property
    def row_rules_applied(self) -> list[str]:
        seen: dict[str, None] = {}
        for page in self.pages:
            seen.update(dict.fromkeys(page.annotations.row_rules_applied))
        return list(seen)

    @property
    def masked_columns(self) -> list[str]:
        seen: dict[str, None] = {}
        for page in self.pages:
            seen.update(dict.fromkeys(page.annotations.masked_columns))
        return list(seen)

    @property
    def column_names(self) -> list[str]:
        return [c.name for c in self.columns]


def collect_pages(first: QueryResult, fetch_next: Callable[[str], QueryResult]) -> FetchedResult:
    """Follow ``page.next_cursor`` until the last page; return all rows in order."""
    out = FetchedResult(columns=list(first.columns), rows=list(first.rows), pages=[first])
    page = first
    while page.page.next_cursor:
        if len(out.pages) >= _MAX_PAGES:
            raise RuntimeError(f"more than {_MAX_PAGES} pages; refusing to continue")
        page = fetch_next(page.page.next_cursor)
        out.rows.extend(page.rows)
        out.pages.append(page)
    return out


def normalize_value(value: Any) -> Comparable:
    """One comparable form for a cell from warded (JSON) or from a raw driver.

    Numbers compare at 9 significant digits (summation order differs between engines);
    integral floats become ints; decimals become numbers; dates and timestamps become
    ISO-8601 text with a ``T`` separator; binary becomes ``base64:<data>`` as in
    ``QueryResult``; nested values become tuples.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, decimal.Decimal):
        value = float(value)
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN"
        if math.isinf(value):
            return "Infinity" if value > 0 else "-Infinity"
        if value.is_integer() and abs(value) < _MAX_EXACT_FLOAT:
            return int(value)
        return float(f"{value:.9g}")
    if isinstance(value, str):
        match = _TIMESTAMP_WITH_SPACE.match(value)
        if match:
            return f"{match.group(1)}T{value[len(match.group(1)) + 1 :]}"
        return value
    if isinstance(value, dt.datetime):
        return value.isoformat()
    if isinstance(value, dt.date | dt.time):
        return value.isoformat()
    if isinstance(value, bytes | bytearray | memoryview):
        return "base64:" + base64.b64encode(bytes(value)).decode("ascii")
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), normalize_value(v)) for k, v in value.items()))
    if isinstance(value, list | tuple):
        return tuple(normalize_value(v) for v in value)
    return str(value)


def normalize_row(row: Any) -> tuple[Comparable, ...]:
    return tuple(normalize_value(v) for v in row)
