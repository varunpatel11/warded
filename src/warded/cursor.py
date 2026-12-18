"""Signed, stateless pagination cursors. Owner: WP-5.

Format: ``base64url(zlib(json(payload))) + "." + base64url(hmac_sha256(key, body))``.
Decode checks, in order: shape and signature (INVALID_CURSOR), tool, subject and role
match the current call (INVALID_CURSOR: a cursor cannot be replayed by someone else or
under another role), ``config_version`` and ``issued_at + ttl_s`` (CURSOR_EXPIRED).
The key comes from ``cursor.secret_env`` or is random per process.
"""

from __future__ import annotations

from warded.ir import CursorPayload

__all__ = ["HmacCursorCodec"]


class HmacCursorCodec:
    """Implements ``warded.interfaces.CursorCodec``."""

    def __init__(self, key: bytes, *, ttl_s: float) -> None:
        raise NotImplementedError("WP-5: HmacCursorCodec")

    def encode(self, payload: CursorPayload) -> str:
        raise NotImplementedError("WP-5: HmacCursorCodec.encode")

    def decode(
        self, token: str, *, tool: str, subject: str, role: str, config_version: str
    ) -> CursorPayload:
        raise NotImplementedError("WP-5: HmacCursorCodec.decode")
