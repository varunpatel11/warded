"""Identity resolvers. Owner: WP-6.

- ``StaticTokenResolver``: bearer token -> subject by constant-time comparison of
  SHA-256 digests (``token_sha256``) or of the value in ``token_env``.
- ``TrustedHeaderResolver``: subject from a header set by an authenticating proxy; also
  requires ``X-Warded-Proxy-Secret`` to equal the secret in ``shared_secret_env``.
- ``LocalResolver``: ``Credentials.local_subject`` (CLI ``--as``, MCP stdio ``--as``);
  only when ``identity.allow_local`` is true. Audited as ``local``.
- ``ChainResolver``: first resolver that recognises the credentials wins.

Roles, groups and attributes always come from ``policies.yaml`` ``principals`` for the
resolved subject; a subject without a binding gets no roles (and is denied on use).
Tokens are never logged or echoed.
"""

from __future__ import annotations

from collections.abc import Mapping

from warded.config.loader import LoadedConfig
from warded.interfaces import IdentityResolver

__all__ = ["build_resolver"]


def build_resolver(config: LoadedConfig, *, environ: Mapping[str, str]) -> IdentityResolver:
    raise NotImplementedError("WP-6: build_resolver")
