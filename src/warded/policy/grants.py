"""Grant matching over the namespace tree. Owner: WP-4.

- A grant's ``path`` is ``*`` or a path prefix. It covers that node and its descendants.
- For an object, the **most specific** covering grant of the active role decides
  (longest ``path``; ``*`` is least specific). Its privilege list is the answer, so a
  narrower grant can remove privileges (``privileges: []`` is an explicit deny).
- ``query`` implies ``discover``. A node is discoverable if its own decision allows
  discover, or if any descendant is discoverable (so ancestors show up in listings).
- Deny by default: no covering grant means no privilege.
"""

from __future__ import annotations

from collections.abc import Sequence

from warded.config.models import Grant
from warded.types import NamespacePath, Privilege

__all__ = ["decide", "most_specific_grant"]


def most_specific_grant(grants: Sequence[Grant], path: NamespacePath) -> Grant | None:
    raise NotImplementedError("WP-4: most_specific_grant")


def decide(grants: Sequence[Grant], path: NamespacePath, privilege: Privilege) -> bool:
    raise NotImplementedError("WP-4: decide")
