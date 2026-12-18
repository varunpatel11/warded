"""Signed, stateless pagination cursors. Owner: WP-5.

Format: ``base64url(zlib(json(payload))) + "." + base64url(hmac_sha256(key, body))``.
Decode checks, in order: shape and signature (INVALID_CURSOR), tool, subject and role
match the current call (INVALID_CURSOR: a cursor cannot be replayed by someone else or
under another role), ``config_version`` and ``issued_at + ttl_s`` (CURSOR_EXPIRED).
The key comes from ``cursor.secret_env`` or is random per process.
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

__all__ = ["HmacCursorCodec"]

MAX_TOKEN_CHARS: Final = 64_000
"""Longest token accepted; anything longer is INVALID_CURSOR before any other work."""

MAX_PAYLOAD_BYTES: Final = 256_000
"""Largest decompressed payload. The signature is checked first, so only tokens this
process signed are ever decompressed; the cap is defence in depth."""

MIN_KEY_BYTES: Final = 16
_FORMAT_VERSION: Final = 1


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
        """Key from the variable named by ``config.secret_env`` when it is set and not
        empty, else a random per-process key (cursors then stop working on restart).
        A short operator secret is stretched with SHA-256, never used as-is."""
        env = os.environ if environ is None else environ
        raw = env.get(config.secret_env, "") if config.secret_env else ""
        key = raw.encode("utf-8") if raw else secrets.token_bytes(32)
        if len(key) < MIN_KEY_BYTES:
            key = hashlib.sha256(b"warded-cursor|" + key).digest()
        return cls(key, ttl_s=config.ttl_s)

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
