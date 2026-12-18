"""Grant matching over the namespace tree. Owner: WP-4.

- A grant's ``path`` is ``*`` or a path prefix. It covers that node and its descendants.
- For an object, the **most specific** covering grant of the active role decides
  (longest ``path``; ``*`` is least specific). Its privilege list is the answer, so a
  narrower grant can remove privileges (``privileges: []`` is an explicit deny).
- ``query`` implies ``discover``. A node is discoverable if its own decision allows
  discover, or if any descendant is discoverable (so ancestors show up in listings).
- Deny by default: no covering grant means no privilege.

Grant paths match namespace parts exactly (case-sensitive): a grant that does not name
an object exactly admits nothing, and the linter reports it as dangling. Two grants with
the same path resolve to the one with fewer privileges (the linter warns about it).
"""

from __future__ import annotations

from collections.abc import Sequence

from warded.config.models import Grant, GrantColumns
from warded.types import NamespacePath, Privilege, split_path

__all__ = [
    "column_allowed",
    "covers",
    "decide",
    "discoverable",
    "grant_parts",
    "most_specific_grant",
    "overlaps",
]

_WILDCARD = "*"


def grant_parts(grant: Grant) -> tuple[str, ...] | None:
    """Parts of the grant path; ``()`` for ``*``; None when the path cannot be parsed
    (such a grant covers nothing)."""
    if grant.path.strip() == _WILDCARD:
        return ()
    try:
        parts = split_path(grant.path)
    except ValueError:
        return None
    if not parts or len(parts) > 4:
        return None
    return parts


def covers(grant: Grant, path: NamespacePath) -> bool:
    """True when the grant applies to ``path`` (the grant path is ``path`` or an ancestor)."""
    parts = grant_parts(grant)
    return parts is not None and len(parts) <= path.depth and path.parts[: len(parts)] == parts


def overlaps(grant: Grant, path: NamespacePath) -> bool:
    """True when the grant applies to ``path`` or to something under it."""
    parts = grant_parts(grant)
    if parts is None:
        return False
    n = min(len(parts), path.depth)
    return parts[:n] == path.parts[:n]


def _rank(grant: Grant) -> int:
    parts = grant_parts(grant)
    if parts is None:
        return -2
    return -1 if parts == () else len(parts)


def most_specific_grant(grants: Sequence[Grant], path: NamespacePath) -> Grant | None:
    """The covering grant with the longest path; ``*`` covers everything (the root too)."""
    best: Grant | None = None
    best_rank = -3
    for grant in grants:
        if not covers(grant, path):
            continue
        rank = _rank(grant)
        if (
            best is None
            or rank > best_rank
            or (rank == best_rank and len(set(grant.privileges)) < len(set(best.privileges)))
        ):
            best, best_rank = grant, rank
    return best


def allows(grant: Grant, privilege: Privilege) -> bool:
    """Whether one grant's privilege list holds ``privilege`` (query implies discover)."""
    held = set(grant.privileges)
    if privilege is Privilege.DISCOVER:
        return Privilege.DISCOVER in held or Privilege.QUERY in held
    return privilege in held


def decide(grants: Sequence[Grant], path: NamespacePath, privilege: Privilege) -> bool:
    """The most specific covering grant's answer for ``privilege`` on ``path`` itself."""
    grant = most_specific_grant(grants, path)
    return grant is not None and allows(grant, privilege)


def discoverable(grants: Sequence[Grant], path: NamespacePath) -> bool:
    """``discover`` on the node itself, or on a descendant that some grant names."""
    if decide(grants, path, Privilege.DISCOVER):
        return True
    for grant in grants:
        parts = grant_parts(grant)
        if parts is None or len(parts) <= path.depth or parts[: path.depth] != path.parts:
            continue
        if decide(grants, NamespacePath(parts), Privilege.DISCOVER):
            return True
    return False


def column_allowed(columns: GrantColumns | None, name: str) -> bool:
    """Grant column rules (raw columns in SQL mode, model fields in semantic mode).
    Matching is case-insensitive, so a rule written in another case still denies."""
    if columns is None:
        return True
    lowered = name.lower()
    if columns.include is not None and lowered not in {c.lower() for c in columns.include}:
        return False
    return lowered not in {c.lower() for c in columns.exclude}
