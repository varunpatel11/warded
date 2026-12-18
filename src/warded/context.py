"""Identity and per-call context.

FROZEN CONTRACT.

Identity always comes from the transport (bearer token, trusted header, or a local
identity fixed when the CLI or stdio server starts), never from tool arguments. A
caller may *select* one of its assigned roles per call; it can never pick its subject.
Exactly one role is active per call (docs/DESIGN.md section 7.2).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from warded.types import AuthMethod, Surface

__all__ = ["AttributeValue", "CallContext", "Credentials", "Principal", "new_query_id"]

AttributeValue = str | tuple[str, ...]
"""An identity attribute: one value or a tuple of values (for IN-style row rules)."""


def _freeze_attributes(attrs: Mapping[str, AttributeValue]) -> Mapping[str, AttributeValue]:
    return MappingProxyType(dict(attrs))


@dataclass(frozen=True, slots=True)
class Principal:
    """A verified caller. Built only by an ``IdentityResolver``; code cannot forge one
    from request arguments."""

    subject: str
    roles: tuple[str, ...]
    display_name: str | None = None
    groups: tuple[str, ...] = ()
    attributes: Mapping[str, AttributeValue] = field(default_factory=dict)
    auth_method: AuthMethod = AuthMethod.STATIC_TOKEN

    def __post_init__(self) -> None:
        object.__setattr__(self, "attributes", _freeze_attributes(self.attributes))

    @property
    def default_role(self) -> str | None:
        """The first assigned role, used when a call names no role."""
        return self.roles[0] if self.roles else None


@dataclass(frozen=True, slots=True)
class Credentials:
    """What a surface extracted from the transport, before verification."""

    surface: Surface
    bearer_token: str | None = None
    headers: Mapping[str, str] = field(default_factory=dict)
    local_subject: str | None = None  # CLI --as / stdio --as; honoured only if allow_local


def new_query_id() -> str:
    """Correlation id for one call; appears in results, errors and the audit log."""
    return uuid.uuid4().hex


@dataclass(frozen=True, slots=True)
class CallContext:
    """Everything a component may know about the current call.

    ``role`` is the single active role. ``deadline`` is a ``time.monotonic()`` value for
    the end-to-end budget; connectors also enforce their own statement timeout.
    """

    query_id: str
    principal: Principal
    role: str
    surface: Surface
    tool: str
    deadline: float
    started_at: float = field(default_factory=time.monotonic)

    @property
    def subject(self) -> str:
        return self.principal.subject

    def remaining_s(self) -> float:
        """Seconds left before the end-to-end deadline (never negative)."""
        return max(0.0, self.deadline - time.monotonic())

    def elapsed_ms(self) -> float:
        return (time.monotonic() - self.started_at) * 1000.0
