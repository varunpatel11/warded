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

import hashlib
import hmac
import logging
from collections.abc import Mapping, Sequence
from typing import Protocol

from warded.config.loader import LoadedConfig
from warded.config.models import PrincipalBinding
from warded.context import AttributeValue, Credentials, Principal
from warded.errors import ErrorCode, WardedError
from warded.interfaces import IdentityResolver
from warded.types import AuthMethod

__all__ = [
    "PROXY_SECRET_HEADER",
    "ChainResolver",
    "LocalResolver",
    "PrincipalDirectory",
    "StaticTokenResolver",
    "TrustedHeaderResolver",
    "build_resolver",
]

logger = logging.getLogger("warded.identity")

PROXY_SECRET_HEADER = "X-Warded-Proxy-Secret"  # noqa: S105 - a header name, not a secret


def _unauthenticated(message: str) -> WardedError:
    return WardedError(ErrorCode.UNAUTHENTICATED, message)


def _header(headers: Mapping[str, str], name: str) -> str | None:
    """Case-insensitive header lookup (transports differ in how they spell names)."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


class PrincipalDirectory:
    """Role bindings and attributes from ``policies.yaml`` ``principals``."""

    def __init__(self, bindings: Sequence[PrincipalBinding]) -> None:
        self._bindings = {b.subject: b for b in bindings}

    def principal(self, subject: str, auth_method: AuthMethod) -> Principal:
        binding = self._bindings.get(subject)
        if binding is None:
            return Principal(subject=subject, roles=(), auth_method=auth_method)
        attributes: dict[str, AttributeValue] = {
            k: (tuple(v) if isinstance(v, list) else v) for k, v in binding.attributes.items()
        }
        return Principal(
            subject=subject,
            roles=tuple(binding.roles),
            display_name=binding.display_name,
            groups=tuple(binding.groups),
            attributes=attributes,
            auth_method=auth_method,
        )


class _Resolver(Protocol):
    def recognises(self, credentials: Credentials) -> bool: ...

    def resolve(self, credentials: Credentials) -> Principal: ...


class StaticTokenResolver:
    """Bearer tokens mapped to subjects. Only SHA-256 digests are kept in memory."""

    def __init__(self, tokens: Sequence[tuple[str, bytes]], directory: PrincipalDirectory) -> None:
        self._tokens = list(tokens)
        self._directory = directory

    def recognises(self, credentials: Credentials) -> bool:
        return credentials.bearer_token is not None

    def resolve(self, credentials: Credentials) -> Principal:
        token = credentials.bearer_token
        if not token:
            raise _unauthenticated("No bearer token was presented.")
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        subject: str | None = None
        for candidate, expected in self._tokens:  # no early exit: constant work per call
            if hmac.compare_digest(digest, expected) and subject is None:
                subject = candidate
        if subject is None:
            raise _unauthenticated("The bearer token is not valid.")
        return self._directory.principal(subject, AuthMethod.STATIC_TOKEN)


class TrustedHeaderResolver:
    """Subject from a header set by an authenticating proxy that also sends the shared
    secret in ``X-Warded-Proxy-Secret``."""

    def __init__(
        self, subject_header: str, secret: str | None, directory: PrincipalDirectory
    ) -> None:
        self._subject_header = subject_header
        self._secret = secret.encode("utf-8") if secret else None
        self._directory = directory

    def recognises(self, credentials: Credentials) -> bool:
        return _header(credentials.headers, PROXY_SECRET_HEADER) is not None

    def resolve(self, credentials: Credentials) -> Principal:
        presented = _header(credentials.headers, PROXY_SECRET_HEADER)
        if self._secret is None or presented is None:
            raise _unauthenticated("Trusted proxy identity is not available.")
        if not hmac.compare_digest(presented.encode("utf-8"), self._secret):
            raise _unauthenticated("The proxy secret is not valid.")
        subject = (_header(credentials.headers, self._subject_header) or "").strip()
        if not subject:
            raise _unauthenticated(f"The proxy did not send {self._subject_header}.")
        return self._directory.principal(subject, AuthMethod.TRUSTED_HEADER)


class LocalResolver:
    """A local identity fixed when the CLI or stdio server starts (development only)."""

    def __init__(self, allowed: bool, directory: PrincipalDirectory) -> None:
        self._allowed = allowed
        self._directory = directory

    def recognises(self, credentials: Credentials) -> bool:
        return credentials.local_subject is not None

    def resolve(self, credentials: Credentials) -> Principal:
        subject = (credentials.local_subject or "").strip()
        if not self._allowed:
            raise _unauthenticated(
                "Local identities are disabled; set identity.allow_local or use a token."
            )
        if not subject:
            raise _unauthenticated("The local identity is empty.")
        return self._directory.principal(subject, AuthMethod.LOCAL)


class ChainResolver:
    """Tries resolvers in order; the first that recognises the credentials decides.

    A resolver that recognises the credentials but rejects them ends the chain, so an
    invalid bearer token never falls through to a weaker identity source.
    """

    def __init__(self, resolvers: Sequence[_Resolver]) -> None:
        self._resolvers = list(resolvers)

    def resolve(self, credentials: Credentials) -> Principal:
        for resolver in self._resolvers:
            if resolver.recognises(credentials):
                return resolver.resolve(credentials)
        raise _unauthenticated("No credentials were presented.")


def build_resolver(config: LoadedConfig, *, environ: Mapping[str, str]) -> IdentityResolver:
    """Chain: bearer tokens, then the trusted proxy header (when enabled), then the local
    identity (refused unless ``identity.allow_local``)."""
    identity = config.project.identity
    directory = PrincipalDirectory(config.policies.principals)
    tokens: list[tuple[str, bytes]] = []
    for entry in identity.tokens:
        if entry.token_sha256 is not None:
            tokens.append((entry.subject, bytes.fromhex(entry.token_sha256)))
        elif entry.token_env is not None:
            value = environ.get(entry.token_env)
            if value:
                tokens.append((entry.subject, hashlib.sha256(value.encode("utf-8")).digest()))
            else:
                logger.warning(
                    "token for subject %r: environment variable %s is not set; ignored",
                    entry.subject,
                    entry.token_env,
                )
    chain: list[_Resolver] = [StaticTokenResolver(tokens, directory)]
    trusted = identity.trusted_header
    if trusted is not None and trusted.enabled:
        secret = environ.get(trusted.shared_secret_env)
        if not secret:
            logger.warning(
                "trusted_header: %s is not set; proxy identities are refused",
                trusted.shared_secret_env,
            )
        chain.append(TrustedHeaderResolver(trusted.subject_header, secret or None, directory))
    chain.append(LocalResolver(identity.allow_local, directory))
    return ChainResolver(chain)
