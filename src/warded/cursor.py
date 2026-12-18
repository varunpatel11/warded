"""Signed, stateless pagination cursors. Owner: WP-5.

Format: ``base64url(zlib(json(payload))) + "." + base64url(hmac_sha256(key, body))``.
Decode checks, in order: shape and signature (INVALID_CURSOR), tool, subject and role
match the current call (INVALID_CURSOR: a cursor cannot be replayed by someone else or
under another role), ``config_version`` and ``issued_at + ttl_s`` (CURSOR_EXPIRED).
The key comes from ``cursor.secret_env`` (at least ``MIN_KEY_BYTES`` bytes, else
CONFIG_INVALID) or is random per process.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import time
import zlib
from collections.abc import Mapping
from typing import Any, Final

from warded.config.models import CursorConfig
from warded.errors import ErrorCode, WardedError
from warded.ir import CursorPayload

__all__ = ["MIN_KEY_BYTES", "HmacCursorCodec", "cursor_key"]

MAX_TOKEN_CHARS: Final = 64_000
"""Longest token accepted; anything longer is INVALID_CURSOR before any other work."""

MAX_PAYLOAD_BYTES: Final = 256_000
"""Largest decompressed payload. The signature is checked first, so only tokens this
process signed are ever decompressed; the cap is defence in depth."""

MIN_KEY_BYTES: Final = 32
"""Shortest signing key accepted: 256 bits, the size of an HMAC-SHA256 output. A shorter
operator secret is refused (CONFIG_INVALID), never stretched: hashing a weak secret makes
it longer, not harder to guess."""
_FORMAT_VERSION: Final = 1


def cursor_key(config: CursorConfig, *, environ: Mapping[str, str] | None = None) -> bytes:
    """The signing key: the UTF-8 value of the variable named by ``config.secret_env``,
    or a random per-process key when ``secret_env`` is unset or the variable is empty
    (cursors then stop working after a restart). A value shorter than ``MIN_KEY_BYTES``
    bytes is CONFIG_INVALID: generate one with ``openssl rand -base64 32``."""
    env = os.environ if environ is None else environ
    raw = env.get(config.secret_env, "") if config.secret_env else ""
    if not raw:
        return secrets.token_bytes(MIN_KEY_BYTES)
    key = raw.encode("utf-8")
    if len(key) < MIN_KEY_BYTES:
        raise WardedError(
            ErrorCode.CONFIG_INVALID,
            f"The cursor key in {config.secret_env} is {len(key)} bytes; it must be at least"
            f" {MIN_KEY_BYTES} bytes.",
            hint="Generate one with 'openssl rand -base64 32'.",
            details={"secret_env": config.secret_env, "min_bytes": MIN_KEY_BYTES},
        )
    return key


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _invalid(reason: str) -> WardedError:
    # The reason goes to details only; it never reveals the key or the payload.
    return WardedError(ErrorCode.INVALID_CURSOR, details={"reason": reason})


class HmacCursorCodec:
    """Implements ``warded.interfaces.CursorCodec``."""

    def __init__(self, key: bytes, *, ttl_s: float) -> None:
        if len(key) < MIN_KEY_BYTES:
            raise WardedError(
                ErrorCode.CONFIG_INVALID,
                f"The cursor signing key must be at least {MIN_KEY_BYTES} bytes.",
            )
        if ttl_s <= 0:
            raise WardedError(ErrorCode.CONFIG_INVALID, "cursor.ttl_s must be positive.")
        self._key = key
        self._ttl_s = ttl_s

    @classmethod
    def from_config(
        cls, config: CursorConfig, *, environ: Mapping[str, str] | None = None
    ) -> HmacCursorCodec:
        """A codec keyed by ``cursor_key``: the operator's secret (at least
        ``MIN_KEY_BYTES`` bytes) or a random per-process key."""
        return cls(cursor_key(config, environ=environ), ttl_s=config.ttl_s)

    def _sign(self, body: str) -> str:
        return _b64e(hmac.new(self._key, body.encode("ascii"), hashlib.sha256).digest())

    def encode(self, payload: CursorPayload) -> str:
        doc = {
            "v": _FORMAT_VERSION,
            "tool": payload.tool,
            "request": payload.request,
            "offset": payload.offset,
            "page_size": payload.page_size,
            "subject": payload.subject,
            "role": payload.role,
            "config_version": payload.config_version,
            "issued_at": payload.issued_at,
            "extra": payload.extra,
        }
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False)
        body = _b64e(zlib.compress(raw.encode("utf-8"), 9))
        return f"{body}.{self._sign(body)}"

    def decode(
        self, token: str, *, tool: str, subject: str, role: str, config_version: str
    ) -> CursorPayload:
        payload = self._verify(token)
        if payload.tool != tool:
            raise _invalid("tool")
        if payload.subject != subject or payload.role != role:
            raise _invalid("caller")
        if payload.config_version != config_version:
            raise WardedError(ErrorCode.CURSOR_EXPIRED, details={"reason": "config_changed"})
        if payload.issued_at + self._ttl_s < time.time():
            raise WardedError(ErrorCode.CURSOR_EXPIRED, details={"reason": "ttl"})
        return payload

    # ------------------------------------------------------------------ internals

    def _verify(self, token: str) -> CursorPayload:
        if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_CHARS:
            raise _invalid("shape")
        if not token.isascii():
            raise _invalid("shape")
        parts = token.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise _invalid("shape")
        body, signature = parts
        if not hmac.compare_digest(self._sign(body), signature):
            raise _invalid("signature")
        try:
            inflater = zlib.decompressobj()
            raw = inflater.decompress(_b64d(body), MAX_PAYLOAD_BYTES)
            if inflater.unconsumed_tail:
                raise _invalid("size")
            doc: Any = json.loads(raw.decode("utf-8"))
        except (binascii.Error, ValueError, zlib.error):
            raise _invalid("encoding") from None
        return _payload_from_doc(doc)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _payload_from_doc(doc: Any) -> CursorPayload:
    if not isinstance(doc, dict) or doc.get("v") != _FORMAT_VERSION:
        raise _invalid("version")
    try:
        tool, request, extra = doc["tool"], doc["request"], doc["extra"]
        offset, page_size = doc["offset"], doc["page_size"]
        subject, role, config_version = doc["subject"], doc["role"], doc["config_version"]
        issued_at = doc["issued_at"]
    except KeyError:
        raise _invalid("fields") from None
    valid = (
        all(isinstance(v, str) for v in (tool, subject, role, config_version))
        and _is_int(offset)
        and _is_int(page_size)
        and offset >= 0
        and page_size >= 1
        and isinstance(request, dict)
        and isinstance(extra, dict)
        and isinstance(issued_at, int | float)
        and not isinstance(issued_at, bool)
    )
    if not valid:
        raise _invalid("fields")
    return CursorPayload(
        tool=tool,
        request=request,
        offset=offset,
        page_size=page_size,
        subject=subject,
        role=role,
        config_version=config_version,
        issued_at=float(issued_at),
        extra=extra,
    )
